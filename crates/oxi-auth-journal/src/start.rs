//! What has to be true before the journal is trusted with an erasure.

use std::collections::BTreeSet;
use std::net::IpAddr;

use aws_sdk_s3::Client;
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region, SharedHttpClient};
use aws_sdk_s3::types::{
    BucketVersioningStatus, ObjectLockConfiguration, ObjectLockEnabled, ObjectLockRetentionMode,
    VersioningConfiguration,
};
use thiserror::Error;

use crate::bucket::{Bucket, Created, StorageError, failure};
use crate::http;
use crate::journal::S3Journal;
use crate::settings::{Lock, MIN_KEY_BYTES, Settings, SigningKeys, Sites};

/// Written once in the life of a bucket. The storage has to refuse the second time.
const ONCE: &str = "check/once";
/// Never there. Whoever may delete it may delete a line.
const NOTHING: &str = "check/nothing";
const NO_VERSION: &str = "00000000-0000-4000-8000-000000000000";

/// Why the journal does not start. An erasure without it would come back with an old copy of the
/// database, so the service must not go on without it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StartError {
    #[error("the setting `{0}` {1}")]
    Setting(&'static str, &'static str),
    #[error("the database and the journal are both at `{0}`: they would be lost together")]
    SameSite(String),
    #[error("the storage is at the address of the database or of this very machine")]
    SameAddress,
    #[error("the address of `{0}` is unknown")]
    UnknownHost(String),
    #[error("TLS of the storage: {0}")]
    Tls(String),
    #[error("the bucket does not keep versions, so a changed line would not be noticed")]
    NoVersions,
    #[error(
        "the bucket does not keep every version for {demanded} days in the mode COMPLIANCE; \
         without that a line can be destroyed"
    )]
    NoLock { demanded: u32 },
    #[error("the storage ignores `If-None-Match`, so two servers could take one place")]
    NotOnlyOnce,
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// The journal works, and somebody could still take a line out of it. Each is also written to the
/// technical journal at every start.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Error)]
pub enum Weakness {
    #[error("nothing keeps the lines from being destroyed")]
    WithoutLock,
    #[error("the access key of the server may change how long the bucket keeps versions")]
    KeyChangesLock,
    #[error("the access key of the server may stop the bucket from keeping versions")]
    KeyChangesVersions,
    #[error("the access key of the server may delete versions")]
    KeyDeletes,
}

impl S3Journal {
    /// Check the settings, the place, and the bucket, and open the journal.
    pub async fn open(settings: Settings) -> Result<(Self, Vec<Weakness>), StartError> {
        let bucket = reach(&settings).await?;
        let weaknesses = weaknesses_of(&bucket, settings.lock).await?;
        for weakness in &weaknesses {
            tracing::warn!(
                name: "erasure_journal_weak",
                target: "oxi_auth.erasure",
                error_category = "config",
                "{weakness}"
            );
        }
        Ok((Self::new(bucket, settings.keys), weaknesses))
    }
}

/// A bucket that keeps its promises, on another machine than the database.
pub(crate) async fn reach(settings: &Settings) -> Result<Bucket, StartError> {
    check_settings(settings)?;
    check_addresses(&settings.endpoint, &settings.sites).await?;
    let bucket = connect(settings, http::client(settings.trusted_ca_file.as_deref())?);
    check_bucket(&bucket, settings.lock).await?;
    Ok(bucket)
}

pub(crate) fn check_settings(settings: &Settings) -> Result<(), StartError> {
    let Settings {
        endpoint,
        bucket,
        prefix,
        sites,
        keys,
        ..
    } = settings;
    if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
        return Err(StartError::Setting("endpoint", "is not an https address"));
    }
    if bucket.trim().is_empty() {
        return Err(StartError::Setting("bucket", "is empty"));
    }
    if !prefix.is_empty() && !prefix.ends_with('/') {
        return Err(StartError::Setting("prefix", "does not end with `/`"));
    }
    let [database, journal] = [&sites.database, &sites.journal].map(|site| site.trim());
    if database.is_empty() {
        return Err(StartError::Setting("sites.database", "is empty"));
    }
    if journal.is_empty() {
        return Err(StartError::Setting("sites.journal", "is empty"));
    }
    if database.to_lowercase() == journal.to_lowercase() {
        return Err(StartError::SameSite(database.to_owned()));
    }
    check_keys(keys)
}

fn check_keys(keys: &SigningKeys) -> Result<(), StartError> {
    if !keys.all.contains_key(&keys.current) {
        return Err(StartError::Setting(
            "keys.current",
            "names a key that is not there",
        ));
    }
    if keys.all.values().any(|key| key.len() < MIN_KEY_BYTES) {
        return Err(StartError::Setting("keys", "has a key under 32 bytes"));
    }
    Ok(())
}

/// The last resort against a mistake. Two containers of one machine have different addresses: only
/// the names of the sites tell that they are lost together.
pub(crate) async fn check_addresses(endpoint: &url::Url, sites: &Sites) -> Result<(), StartError> {
    let storage = addresses(endpoint.host_str().unwrap_or_default()).await?;
    if storage
        .iter()
        .any(|ip| ip.is_loopback() || ip.is_unspecified())
    {
        return Err(StartError::SameAddress);
    }
    let database = sites.database_host.trim();
    if database.is_empty() {
        return Err(StartError::Setting("sites.database_host", "is empty"));
    }
    // A socket: the database is on this machine, whose own address the storage does not have.
    if database.starts_with('/') {
        return Ok(());
    }
    if addresses(database).await?.is_disjoint(&storage) {
        Ok(())
    } else {
        Err(StartError::SameAddress)
    }
}

async fn addresses(host: &str) -> Result<BTreeSet<IpAddr>, StartError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let found = tokio::net::lookup_host((bare, 0)).await;
    let found: BTreeSet<IpAddr> = found
        .map_err(|_| StartError::UnknownHost(host.to_owned()))?
        .map(|address| address.ip().to_canonical())
        .collect();
    if found.is_empty() {
        return Err(StartError::UnknownHost(host.to_owned()));
    }
    Ok(found)
}

pub(crate) fn connect(settings: &Settings, http: SharedHttpClient) -> Bucket {
    let credentials = Credentials::new(
        settings.access_key_id.clone(),
        settings.secret_access_key.expose_secret(),
        None,
        None,
        "oxi-auth-journal",
    );
    let config = aws_sdk_s3::Config::builder()
        .behavior_version(BehaviorVersion::v2026_12_14())
        .http_client(http)
        .endpoint_url(settings.endpoint.as_str())
        .region(Region::new(settings.region.clone()))
        .credentials_provider(credentials)
        .force_path_style(true)
        .retry_config(RetryConfig::standard())
        .build();
    Bucket::new(
        Client::from_conf(config),
        settings.bucket.clone(),
        settings.prefix.clone(),
    )
}

pub(crate) async fn check_bucket(bucket: &Bucket, lock: Lock) -> Result<(), StartError> {
    let versions = bucket
        .client()
        .get_bucket_versioning()
        .bucket(bucket.name())
        .send()
        .await
        .map_err(|e| failure(&e))?;
    if versions.status() != Some(&BucketVersioningStatus::Enabled) {
        return Err(StartError::NoVersions);
    }
    if let Lock::Compliance { at_least_days } = lock {
        let configuration = lock_of(bucket).await?;
        if !configuration.is_some_and(|lock| keeps(&lock, at_least_days)) {
            return Err(StartError::NoLock {
                demanded: at_least_days,
            });
        }
    }
    // The first write of a new bucket is not refused, the second one has to be.
    for _ in 0..2 {
        if bucket.create(ONCE, "{}".to_owned()).await? == Created::Exists {
            return Ok(());
        }
    }
    Err(StartError::NotOnlyOnce)
}

async fn lock_of(bucket: &Bucket) -> Result<Option<ObjectLockConfiguration>, StorageError> {
    let answer = bucket
        .client()
        .get_object_lock_configuration()
        .bucket(bucket.name())
        .send()
        .await;
    match answer {
        Ok(answer) => Ok(answer.object_lock_configuration),
        Err(e) => match failure(&e) {
            StorageError::Answered(code) if code == "ObjectLockConfigurationNotFoundError" => {
                Ok(None)
            }
            other => Err(other),
        },
    }
}

fn keeps(lock: &ObjectLockConfiguration, at_least_days: u32) -> bool {
    let retention = lock.rule().and_then(|rule| rule.default_retention());
    let Some(retention) = retention else {
        return false;
    };
    let days = i64::from(retention.days().unwrap_or_default())
        + 365 * i64::from(retention.years().unwrap_or_default());
    lock.object_lock_enabled() == Some(&ObjectLockEnabled::Enabled)
        && retention.mode() == Some(&ObjectLockRetentionMode::Compliance)
        && days >= i64::from(at_least_days)
}

/// Try what the key of a server must not be able to do. Each attempt writes what is there already
/// or deletes what is not there, so nothing changes when it succeeds.
pub(crate) async fn weaknesses_of(
    bucket: &Bucket,
    lock: Lock,
) -> Result<Vec<Weakness>, StorageError> {
    let mut found = Vec::new();
    let client = bucket.client();
    if lock == Lock::Without {
        found.push(Weakness::WithoutLock);
    } else {
        let same = lock_of(bucket).await?;
        let answer = client
            .put_object_lock_configuration()
            .bucket(bucket.name())
            .set_object_lock_configuration(same)
            .send()
            .await;
        if permitted(answer.map_err(|e| failure(&e)))? {
            found.push(Weakness::KeyChangesLock);
        }
    }
    let same = VersioningConfiguration::builder()
        .status(BucketVersioningStatus::Enabled)
        .build();
    let answer = client
        .put_bucket_versioning()
        .bucket(bucket.name())
        .versioning_configuration(same)
        .send()
        .await;
    if permitted(answer.map_err(|e| failure(&e)))? {
        found.push(Weakness::KeyChangesVersions);
    }
    if permitted(bucket.destroy(NOTHING, NO_VERSION).await)? {
        found.push(Weakness::KeyDeletes);
    }
    Ok(found)
}

/// Any answer but a refusal means that the key is let through.
fn permitted<T>(answer: Result<T, StorageError>) -> Result<bool, StorageError> {
    match answer {
        Err(StorageError::Refused) => Ok(false),
        Err(StorageError::Unreachable) => Err(StorageError::Unreachable),
        Ok(_) | Err(_) => Ok(true),
    }
}
