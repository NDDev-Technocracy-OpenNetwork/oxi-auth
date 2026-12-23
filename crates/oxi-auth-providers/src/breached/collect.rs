//! Collecting the public Pwned Passwords list part by part into a breached password file.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::ports::BreachListKind;
use oxi_auth_core::{AuthError, AuthResult};
use reqwest::header::RETRY_AFTER;
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval, sleep_until};

use super::file::{write_atomically, write_breached_password_file};
use super::format::{DIGEST_BYTES, ListSource, TOTAL_RANGES};
use super::key_of_digest;
use crate::http_client::build_pooled_rustls_client;

/// Range API of the public list. It returns SHA-1 suffixes with the number of times each was seen.
pub const DEFAULT_RANGE_URL: &str = "https://api.pwnedpasswords.com/range";

/// Parts saved together. An interrupted collection repeats at most one such batch.
const BATCH_RANGES: u32 = 256;
const MAX_REQUESTS_PER_SECOND: u32 = 200;
const MAX_CONCURRENT_REQUESTS: usize = 32;
const MAX_RANGE_BYTES: usize = 1024 * 1024;
const MAX_ATTEMPTS: u32 = 8;
const MAX_PAUSE: Duration = Duration::from_secs(300);
/// Says what the client does and nothing about who runs it.
const USER_AGENT: &str = concat!("breached-password-file/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone)]
pub struct CollectOptions {
    pub range_url: String,
    /// Keeps the collected parts, so that the same command continues an interrupted collection.
    pub work_dir: PathBuf,
    pub out: PathBuf,
    /// Keep a password seen at least this many times.
    pub threshold: u32,
    pub requests_per_second: u32,
    /// Collect only this many first parts. A server refuses the resulting file.
    pub ranges: u32,
    /// First pause after a failed request, doubled with every further attempt.
    pub retry_pause: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectProgress {
    pub ranges_done: u32,
    pub ranges_total: u32,
    pub entries: u64,
}

/// What the parts in a work directory belong to. Different options must not mix in one file.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Collection {
    range_url: String,
    threshold: u32,
    ranges: u32,
    started_at: DateTime<Utc>,
}

/// Collect the list and write the file. Returns the SHA-256 the file ends with.
pub async fn collect(
    options: &CollectOptions,
    now: DateTime<Utc>,
    mut on_progress: impl FnMut(CollectProgress),
) -> AuthResult<String> {
    let base = Url::parse(options.range_url.trim_end_matches('/'))
        .map_err(|e| AuthError::InvalidConfig(format!("invalid range URL: {e}")))?;
    let is_loopback = match base.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    let scheme_ok = base.scheme() == "https" || (base.scheme() == "http" && is_loopback);
    if !scheme_ok {
        return Err(AuthError::InvalidConfig(
            "range URL must use https (http is permitted only for loopback)".to_owned(),
        ));
    }
    if !base.username().is_empty() || base.password().is_some() {
        return Err(AuthError::InvalidConfig(
            "range URL must not contain embedded credentials".to_owned(),
        ));
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err(AuthError::InvalidConfig(
            "range URL must not contain a query string or fragment".to_owned(),
        ));
    }
    if !(1..=MAX_REQUESTS_PER_SECOND).contains(&options.requests_per_second) {
        return Err(AuthError::InvalidConfig(format!(
            "requests per second must be in 1..={MAX_REQUESTS_PER_SECOND}"
        )));
    }
    if !(1..=TOTAL_RANGES).contains(&options.ranges) || options.threshold == 0 {
        return Err(AuthError::InvalidConfig(format!(
            "the number of parts must be in 1..={TOTAL_RANGES} and the threshold at least 1"
        )));
    }
    if options.retry_pause > MAX_PAUSE {
        return Err(AuthError::InvalidConfig(format!(
            "retry pause must be at most {} seconds",
            MAX_PAUSE.as_secs()
        )));
    }
    let collection = open_work_dir(options, now)?;

    let mut ticks = interval(Duration::from_secs(1) / options.requests_per_second);
    // A slow answer must not be followed by a burst.
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let fetcher = Arc::new(Fetcher {
        http: build_pooled_rustls_client(
            Duration::from_secs(10),
            Duration::from_secs(60),
            USER_AGENT,
        )?,
        base,
        pace: Mutex::new(Pace {
            ticks,
            resume_at: Instant::now(),
        }),
        threshold: options.threshold,
        retry_pause: options.retry_pause,
    });

    let mut keys = Vec::new();
    for first in (0..options.ranges).step_by(BATCH_RANGES as usize) {
        let end = options.ranges.min(first.saturating_add(BATCH_RANGES));
        let path = options.work_dir.join(format!("{first:05x}.keys"));
        let batch = match read_batch(&path)? {
            Some(saved) => saved,
            None => {
                let fresh = fetch_batch(&fetcher, first..end).await?;
                write_batch(&path, &fresh)?;
                fresh
            }
        };
        keys.extend(batch);
        on_progress(CollectProgress {
            ranges_done: end,
            ranges_total: options.ranges,
            entries: keys.len() as u64,
        });
    }

    let source = ListSource {
        kind: BreachListKind::Production,
        source: format!(
            "Have I Been Pwned, Pwned Passwords, {}",
            collection.range_url
        ),
        collected_at: collection.started_at,
        threshold: collection.threshold,
        ranges: collection.ranges,
    };
    let out = options.out.clone();
    let digest =
        tokio::task::spawn_blocking(move || write_breached_password_file(&out, &source, keys))
            .await
            .map_err(|e| AuthError::InvalidConfig(format!("building the filter failed: {e}")))??;
    Ok(digest)
}

fn open_work_dir(options: &CollectOptions, now: DateTime<Utc>) -> AuthResult<Collection> {
    std::fs::create_dir_all(&options.work_dir).map_err(|e| disk_err(&options.work_dir, &e))?;
    let path = options.work_dir.join("collection.json");
    let mut wanted = Collection {
        range_url: options.range_url.trim_end_matches('/').to_owned(),
        threshold: options.threshold,
        ranges: options.ranges,
        started_at: now,
    };
    match std::fs::read(&path) {
        Ok(raw) => {
            let saved: Collection = serde_json::from_slice(&raw).map_err(|e| {
                AuthError::InvalidConfig(format!("{} is damaged: {e}", path.display()))
            })?;
            wanted.started_at = saved.started_at;
            if saved != wanted {
                return Err(AuthError::InvalidConfig(format!(
                    "{} holds a collection with other options; use an empty directory",
                    options.work_dir.display()
                )));
            }
            Ok(saved)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let raw =
                serde_json::to_vec(&wanted).map_err(|e| AuthError::Serialization(e.to_string()))?;
            write_atomically(&path, |out| std::io::Write::write_all(out, &raw))
                .map_err(|e| disk_err(&path, &e))?;
            Ok(wanted)
        }
        Err(e) => Err(disk_err(&path, &e)),
    }
}

/// `None` when the batch has to be fetched: it was never saved or its checksum does not match.
fn read_batch(path: &Path) -> AuthResult<Option<Vec<u64>>> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(disk_err(path, &e)),
    };
    let Some((digest, body)) = raw.split_at_checked(DIGEST_BYTES) else {
        return Ok(None);
    };
    if Sha256::digest(body).as_slice() != digest {
        return Ok(None);
    }
    Ok(Some(
        body.as_chunks::<8>()
            .0
            .iter()
            .map(|key| u64::from_le_bytes(*key))
            .collect(),
    ))
}

fn write_batch(path: &Path, keys: &[u64]) -> AuthResult<()> {
    let body: Vec<u8> = keys.iter().flat_map(|key| key.to_le_bytes()).collect();
    write_atomically(path, |out| {
        std::io::Write::write_all(out, &Sha256::digest(&body))?;
        std::io::Write::write_all(out, &body)
    })
    .map_err(|e| disk_err(path, &e))
}

fn disk_err(path: &Path, source: &std::io::Error) -> AuthError {
    AuthError::StoreUnavailable(format!("{}: {source}", path.display()))
}

async fn fetch_batch(fetcher: &Arc<Fetcher>, ranges: std::ops::Range<u32>) -> AuthResult<Vec<u64>> {
    let mut running = JoinSet::new();
    let mut keys = Vec::new();
    for range in ranges {
        if running.len() >= MAX_CONCURRENT_REQUESTS
            && let Some(done) = running.join_next().await
        {
            keys.extend(joined(done)?);
        }
        let fetcher = Arc::clone(fetcher);
        running.spawn(async move { fetcher.fetch(range).await });
    }
    while let Some(done) = running.join_next().await {
        keys.extend(joined(done)?);
    }
    // Answers come in any order, the saved batch does not depend on it.
    keys.sort_unstable();
    Ok(keys)
}

fn joined(done: Result<AuthResult<Vec<u64>>, tokio::task::JoinError>) -> AuthResult<Vec<u64>> {
    done.map_err(|e| AuthError::StoreUnavailable(format!("a download task failed: {e}")))?
}

/// Shared by all requests: a failure of one makes every other one wait.
struct Pace {
    ticks: Interval,
    resume_at: Instant,
}

struct Fetcher {
    http: Client,
    base: Url,
    pace: Mutex<Pace>,
    threshold: u32,
    retry_pause: Duration,
}

enum FetchError {
    /// Worth another attempt, not earlier than after this pause.
    Retry {
        why: String,
        pause: Duration,
    },
    Fatal(String),
}

impl Fetcher {
    async fn fetch(&self, range: u32) -> AuthResult<Vec<u64>> {
        let mut pause = self.retry_pause;
        let mut attempt = 1;
        loop {
            {
                let mut pace = self.pace.lock().await;
                sleep_until(pace.resume_at).await;
                pace.ticks.tick().await;
            }
            let (why, asked) = match self.request(range).await {
                Ok(keys) => return Ok(keys),
                Err(FetchError::Retry { why, pause }) => (why, pause),
                Err(FetchError::Fatal(why)) => {
                    return Err(AuthError::StoreUnavailable(format!(
                        "part {range:05X}: {why}"
                    )));
                }
            };
            if attempt == MAX_ATTEMPTS || asked > MAX_PAUSE {
                return Err(AuthError::StoreUnavailable(format!(
                    "part {range:05X} failed after {attempt} attempts: {why}; run the same command later to continue"
                )));
            }
            let wait = pause.max(asked).min(MAX_PAUSE);
            let resume_at = Instant::now()
                .checked_add(wait)
                .unwrap_or_else(Instant::now);
            let mut pace = self.pace.lock().await;
            pace.resume_at = pace.resume_at.max(resume_at);
            drop(pace);
            pause = pause.saturating_mul(2).min(MAX_PAUSE);
            attempt = attempt.saturating_add(1);
        }
    }

    async fn request(&self, range: u32) -> Result<Vec<u64>, FetchError> {
        let retry = |why: String| FetchError::Retry {
            why,
            pause: Duration::ZERO,
        };
        let url = format!("{}/{range:05X}", self.base);
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| retry(e.to_string()))?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            let seconds = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok()?.trim().parse().ok())
                .unwrap_or(0);
            return Err(FetchError::Retry {
                why: format!("HTTP {status}"),
                pause: Duration::from_secs(seconds),
            });
        }
        if status != StatusCode::OK {
            return Err(FetchError::Fatal(format!("HTTP {status}")));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RANGE_BYTES as u64)
        {
            return Err(FetchError::Fatal("the answer is too long".to_owned()));
        }
        let mut body = Vec::new();
        while let Some(part) = response.chunk().await.map_err(|e| retry(e.to_string()))? {
            if body.len().saturating_add(part.len()) > MAX_RANGE_BYTES {
                return Err(FetchError::Fatal("the answer is too long".to_owned()));
            }
            body.extend_from_slice(&part);
        }
        parse_range(range, &body, self.threshold).map_err(FetchError::Fatal)
    }
}

/// Every line has to be understood: a skipped one would be a leaked password reported as clean.
fn parse_range(range: u32, body: &[u8], threshold: u32) -> Result<Vec<u64>, String> {
    let text = std::str::from_utf8(body).map_err(|e| e.to_string())?;
    let mut keys = Vec::new();
    let mut lines = 0_usize;
    for line in text.lines() {
        lines += 1;
        let entry = line
            .split_once(':')
            .and_then(|(suffix, count)| Some((suffix, count.trim().parse::<u64>().ok()?)));
        let Some((suffix, count)) = entry else {
            return Err(format!("line {lines} is not `suffix:count`"));
        };
        let mut digest = [0; 20];
        hex::decode_to_slice(format!("{range:05X}{suffix}"), &mut digest)
            .map_err(|e| format!("line {lines}: {e}"))?;
        if count >= u64::from(threshold) {
            keys.push(key_of_digest(&digest));
        }
    }
    if lines == 0 {
        return Err("the answer is empty".to_owned());
    }
    Ok(keys)
}
