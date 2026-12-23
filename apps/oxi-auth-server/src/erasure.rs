//! External S3 erasure journal configuration and operator commands (`recover`,
//! `acknowledge-journal-damage`).
//!
//! Configuration errors name the field and never repeat secret values.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use clap::Args;
use oxi_auth_core::AuthError;
use oxi_auth_core::code::Code;
use oxi_auth_core::erasure::{By, Eraser, ReplayStop, Stage};
use oxi_auth_core::ports::ErasureStore;
use oxi_auth_core::secret::SecretString;
use oxi_auth_journal::{AcknowledgeError, Lock, S3Journal, Settings, SigningKeys, Sites};
use oxi_auth_pg::store::{
    MergeLedgerHook, clear_recovery_stop, module_erasure_steps, reset_stopped_recovery,
    run_recovery,
};
use oxi_auth_providers::config_file;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::database::DatabaseArgs;

/// SOPS-rendered JSON configuration for `oxi-auth-journal` (`--erasure-journal-file`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErasureJournalFileSchema {
    endpoint: String,
    region: String,
    bucket: String,
    #[serde(default)]
    prefix: String,
    access_key_id: String,
    secret_access_key: SecretString,
    #[serde(default)]
    trusted_ca_file: Option<PathBuf>,
    sites: SitesEntry,
    lock: LockEntry,
    keys: KeysEntry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SitesEntry {
    database: String,
    journal: String,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum LockEntry {
    Compliance { at_least_days: u32 },
    Without,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysEntry {
    current: String,
    all: BTreeMap<String, SecretString>,
}

/// Arguments for `oxi-auth-server recover`.
#[derive(Args, Debug)]
pub struct RecoverArgs {
    /// RFC 3339 timestamp when the restored database copy was made. Required when starting a new
    /// recovery; optional when resuming an open recovery.
    #[arg(long)]
    pub copy_made_at: Option<String>,

    /// Explicit new database mark (`erasure_base.mark`) to install once recovery finishes.
    #[arg(long, conflicts_with = "rotate_base_mark")]
    pub new_base_mark: Option<Uuid>,

    /// Generate a fresh UUIDv7 database mark once recovery finishes and print it in the summary.
    #[arg(long, default_value_t = false)]
    pub rotate_base_mark: bool,

    /// Lease duration in seconds claimed for each module erasure step during replay.
    #[arg(
        long,
        default_value_t = 600,
        value_parser = clap::value_parser!(u64).range(30..=3600)
    )]
    pub step_lease_secs: u64,
}

/// Arguments for `oxi-auth-server acknowledge-journal-damage`.
#[derive(Args, Debug)]
pub struct AcknowledgeJournalDamageArgs {
    /// Exact damaged object place reported by the erasure journal
    /// (for example `chain/00000000000000000005` or `lines/<erasure-uuid>`).
    #[arg(long)]
    pub place: String,

    /// Operator incident reference or explanation recorded with the timestamp (non-empty,
    /// <= 256 bytes, no control characters, no PII).
    #[arg(long)]
    pub note: String,
}

/// Arguments for `oxi-auth-server clear-recovery-stop`.
#[derive(Args, Debug)]
pub struct ClearRecoveryStopArgs {
    /// Recovery ID currently stopped on a `ReplayStop` (`TooShort` or `TwoLines`; `Unreadable`
    /// requires `acknowledge-journal-damage`).
    #[arg(long)]
    pub recovery_id: Uuid,

    /// Operator incident reference explaining why re-reading the journal is now safe (non-empty,
    /// <= 256 bytes, no control characters, no PII).
    #[arg(long)]
    pub note: String,
}

/// Arguments for `oxi-auth-server confirm-holds`.
#[derive(Args, Debug)]
pub struct ConfirmHoldsArgs {
    /// Waiting erasure request restarted by a restore whose holds have been verified and restored.
    #[arg(long)]
    pub erasure_id: Uuid,

    /// Recovery ID that restarted this waiting erasure request.
    #[arg(long)]
    pub recovery_id: Uuid,
}

/// Parse `--copy-made-at <RFC3339>` and reject timestamps in the future (which would suppress
/// `ReplayStop::TooShort`).
pub fn parse_copy_made_at(raw: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    let parsed = DateTime::parse_from_rfc3339(raw)
        .map_err(|err| format!("invalid --copy-made-at timestamp: {err}"))?
        .with_timezone(&Utc);
    if parsed > now {
        return Err(
            "--copy-made-at must not be in the future; pass the actual time the backup copy was made"
                .to_owned(),
        );
    }
    Ok(parsed)
}

/// Validate the `people` code (falls back to the PostgreSQL schema name).
pub fn people_code(explicit: Option<&str>, schema: &str) -> Result<Code, String> {
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(schema);
    Code::new(raw).map_err(|err| format!("--erasure-people: {err}"))
}

/// Parse and validate `OXI_AUTH_ERASURE_JOURNAL_FILE` without leaking secrets in error messages.
pub fn load_journal_settings(path: &Path, database_host: String) -> Result<Settings, String> {
    let parsed: ErasureJournalFileSchema = config_file::read(path)?;
    let endpoint = Url::parse(parsed.endpoint.trim())
        .map_err(|_| "endpoint: must be a valid https URL".to_owned())?;
    if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
        return Err("endpoint: must be an https URL with a host".to_owned());
    }
    if parsed.region.trim().is_empty() {
        return Err("region: must not be empty".to_owned());
    }
    if parsed.bucket.trim().is_empty() {
        return Err("bucket: must not be empty".to_owned());
    }
    if !parsed.prefix.is_empty() && !parsed.prefix.ends_with('/') {
        return Err("prefix: must be empty or end with `/`".to_owned());
    }
    if parsed.access_key_id.trim().is_empty() {
        return Err("access_key_id: must not be empty".to_owned());
    }
    if parsed.secret_access_key.is_empty() {
        return Err("secret_access_key: must not be empty".to_owned());
    }
    let db_site = parsed.sites.database.trim();
    let journal_site = parsed.sites.journal.trim();
    if db_site.is_empty() {
        return Err("sites.database: must not be empty".to_owned());
    }
    if journal_site.is_empty() {
        return Err("sites.journal: must not be empty".to_owned());
    }
    if db_site.to_lowercase() == journal_site.to_lowercase() {
        return Err(
            "sites.database, sites.journal: database and journal must not be on the same site"
                .to_owned(),
        );
    }
    let lock = match parsed.lock {
        LockEntry::Compliance { at_least_days } => {
            if at_least_days == 0 {
                return Err("lock.at_least_days: must be at least 1 day".to_owned());
            }
            Lock::Compliance { at_least_days }
        }
        LockEntry::Without => Lock::Without,
    };
    if parsed.keys.current.trim().is_empty() || !parsed.keys.all.contains_key(&parsed.keys.current)
    {
        return Err("keys.current: must name a key present in keys.all".to_owned());
    }
    if parsed.keys.all.values().any(|secret| secret.len() < 32) {
        return Err("keys.all: every signing key must be at least 32 bytes".to_owned());
    }

    Ok(Settings {
        endpoint,
        region: parsed.region.trim().to_owned(),
        bucket: parsed.bucket.trim().to_owned(),
        prefix: parsed.prefix,
        access_key_id: parsed.access_key_id.trim().to_owned(),
        secret_access_key: parsed.secret_access_key,
        trusted_ca_file: parsed.trusted_ca_file,
        sites: Sites {
            database: db_site.to_owned(),
            journal: journal_site.to_owned(),
            database_host,
        },
        lock,
        keys: SigningKeys {
            current: parsed.keys.current,
            all: parsed.keys.all,
        },
    })
}

/// Open and validate the S3 erasure journal.
pub async fn open_journal(path: &Path, database_host: String) -> Result<S3Journal, String> {
    let settings = load_journal_settings(path, database_host)?;
    let (journal, _weaknesses) = S3Journal::open(settings)
        .await
        .map_err(|err| format!("erasure journal startup check failed: {err}"))?;
    Ok(journal)
}

/// `oxi-auth-server recover`: replay the external erasure journal after restoring a database copy.
pub async fn run_recover(
    database: &DatabaseArgs,
    journal_file: Option<&Path>,
    args: &RecoverArgs,
) -> Result<(), String> {
    let journal_path = journal_file.ok_or_else(|| {
        "recover requires OXI_AUTH_ERASURE_JOURNAL_FILE (--erasure-journal-file)".to_owned()
    })?;
    let database_host = database.database_host()?;
    let journal = open_journal(journal_path, database_host).await?;
    let pg_store = database.connect(4).await?;

    let outcome = async {
        let now = Utc::now();
        let steps = module_erasure_steps(pg_store.db().clone())
            .map_err(|err| format!("erasure coverage check failed: {err}"))?;
        let eraser = Eraser::new(journal, steps)
            .map_err(|err| format!("failed constructing eraser: {err}"))?;
        pg_store
            .register_steps(eraser.steps(), now)
            .await
            .map_err(|err| format!("failed registering erasure steps: {err}"))?;

        let state = pg_store
            .readiness_state()
            .await
            .map_err(|err| format!("failed reading erasure readiness state: {err}"))?;
        let open_recovery = state
            .recovery
            .as_ref()
            .filter(|recovery| recovery.finished_at.is_none());

        let (recovery_id, copy_made_at) = if let Some(open) = open_recovery {
            if let Some(stop) = &state.stop {
                return Err(format!(
                    "recovery {} is stopped: {}",
                    open.id,
                    describe_stop(stop)
                ));
            }
            (open.id, open.copy_made_at)
        } else {
            let raw_copy_made_at = args.copy_made_at.as_deref().ok_or_else(|| {
                "--copy-made-at <RFC3339> is required when starting a new recovery".to_owned()
            })?;
            let parsed_copy_made_at = parse_copy_made_at(raw_copy_made_at, now)?;
            let started = pg_store
                .begin_recovery(Uuid::now_v7(), parsed_copy_made_at, now)
                .await
                .map_err(|err| format!("failed starting erasure recovery: {err}"))?;
            (started.id, started.copy_made_at)
        };

        let new_base_mark = args
            .new_base_mark
            .or_else(|| args.rotate_base_mark.then(Uuid::now_v7));
        let lease = Duration::seconds(
            i64::try_from(args.step_lease_secs).map_err(|_| "step lease overflow".to_owned())?,
        );
        let recovered = run_recovery(
            &pg_store,
            &eraser,
            &MergeLedgerHook,
            recovery_id,
            new_base_mark,
            lease,
            now,
        )
        .await
        .map_err(|err| match err {
            AuthError::ErasureStopped(stop) => {
                format!("erasure recovery stopped: {}", describe_stop(&stop))
            }
            other => format!("erasure recovery stopped: {other}"),
        })?;

        let final_state = pg_store
            .readiness_state()
            .await
            .map_err(|err| format!("failed reading final erasure readiness state: {err}"))?;
        let summary = serde_json::json!({
            "recovered": recovered.finished_at.is_some(),
            "recovery_id": recovered.id,
            "copy_made_at": copy_made_at,
            "finished_at": recovered.finished_at,
            "base_mark": final_state.base_mark,
        });
        println!("{summary}");
        if recovered.finished_at.is_none() {
            return Err(
                "recovery is still open because one or more erasure steps are pending or failing; \
                 inspect the failing step and re-run recover"
                    .to_owned(),
            );
        }
        Ok(())
    }
    .await;

    pg_store.close().await;
    outcome
}

/// `oxi-auth-server acknowledge-journal-damage`: explicitly record a human operator's
/// acknowledgement for one damaged object place in the S3 erasure journal (and clear a matching
/// `ReplayStop::Unreadable` on an open PostgreSQL recovery so `recover` can be re-run).
pub async fn run_acknowledge_damage(
    database: &DatabaseArgs,
    journal_file: Option<&Path>,
    args: &AcknowledgeJournalDamageArgs,
) -> Result<(), String> {
    let journal_path = journal_file.ok_or_else(|| {
        "acknowledge-journal-damage requires OXI_AUTH_ERASURE_JOURNAL_FILE \
         (--erasure-journal-file)"
            .to_owned()
    })?;
    let database_host = database.database_host()?;
    let journal = open_journal(journal_path, database_host).await?;
    let now = Utc::now();
    let ack = journal
        .acknowledge_damage(&args.place, &args.note, now)
        .await
        .map_err(|err| {
            format!(
                "cannot acknowledge journal damage: {}",
                describe_ack_err(&err)
            )
        })?;

    let pg_store = database.connect(2).await?;
    let cleared_result: Result<bool, String> = async {
        let state = pg_store
            .readiness_state()
            .await
            .map_err(|err| format!("failed reading erasure readiness state: {err}"))?;
        let matching_recovery = state
            .recovery
            .as_ref()
            .filter(|recovery| recovery.finished_at.is_none())
            .filter(|_| {
                matches!(
                    &state.stop,
                    Some(ReplayStop::Unreadable { place, .. }) if place == &ack.place
                )
            });
        if let Some(open) = matching_recovery {
            clear_recovery_stop(&pg_store, &journal, open.id, &ack.place)
                .await
                .map_err(|err| format!("failed clearing matching recovery stop: {err}"))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    .await;
    pg_store.close().await;
    let recovery_stop_cleared = cleared_result?;

    let summary = serde_json::json!({
        "acknowledged": true,
        "place": ack.place,
        "disposition": ack.disposition,
        "observed_versions": ack.observed_versions,
        "observed_hidden": ack.observed_hidden,
        "accepted_version": ack.accepted_version,
        "acknowledged_at": ack.acknowledged_at,
        "recovery_stop_cleared": recovery_stop_cleared,
    });
    println!("{summary}");
    Ok(())
}

/// `oxi-auth-server clear-recovery-stop`: clear a persisted non-`Unreadable` `ReplayStop`
/// (`TooShort` or `TwoLines`) on an open recovery, durably record the operator incident note in
/// `event_outbox`, and rewind the journal cursor so `recover` re-verifies the entire journal.
/// Readiness stays closed until `recover` finishes.
pub async fn run_clear_recovery_stop(
    database: &DatabaseArgs,
    args: &ClearRecoveryStopArgs,
) -> Result<(), String> {
    let note = args.note.trim();
    if note.is_empty() || note.len() > 256 || note.chars().any(char::is_control) {
        return Err(
            "--note must be non-empty, at most 256 bytes, and contain no control characters"
                .to_owned(),
        );
    }
    let now = Utc::now();
    let pg_store = database.connect(2).await?;
    let outcome: Result<(), String> = async {
        let mut tx = pg_store
            .db()
            .identity_write()
            .await
            .map_err(|err| format!("failed opening identity transaction: {err}"))?;
        let reset = reset_stopped_recovery(&mut tx, args.recovery_id, note, now).await;
        tx.finish(reset)
            .await
            .map_err(|err| format!("cannot clear recovery stop: {err}"))?;
        Ok(())
    }
    .await;
    pg_store.close().await;
    outcome?;

    tracing::warn!(
        name: "erasure_recovery_stop_cleared",
        target: "oxi_auth.erasure",
        error_category = "internal",
        "operator explicitly reset a stopped erasure recovery to re-read the journal"
    );
    let summary = serde_json::json!({
        "cleared": true,
        "recovery_id": args.recovery_id,
        "note": note,
        "cleared_at": now,
    });
    println!("{summary}");
    Ok(())
}

/// `oxi-auth-server confirm-holds`: confirm that legal holds for a waiting erasure restarted by
/// a post-restore recovery have been verified and restored so the request can proceed to sealing
/// once its return window expires.
pub async fn run_confirm_holds(
    database: &DatabaseArgs,
    args: &ConfirmHoldsArgs,
) -> Result<(), String> {
    let pg_store = database.connect(2).await?;
    let outcome = pg_store
        .confirm_holds(args.erasure_id, args.recovery_id, By::Operator)
        .await
        .map_err(|err| format!("cannot confirm erasure holds: {err}"));
    pg_store.close().await;
    let erasure = outcome?;
    let until = match erasure.stage {
        Stage::Waiting { until, .. } => Some(until),
        _ => None,
    };
    let summary = serde_json::json!({
        "confirmed": true,
        "erasure_id": erasure.id,
        "recovery_id": args.recovery_id,
        "until": until,
    });
    println!("{summary}");
    Ok(())
}

fn sanitize_cli_place(place: &str) -> String {
    if let Some(digits) = place
        .strip_prefix("chain/")
        .or_else(|| place.strip_prefix("anchor/"))
        && digits.len() == 20
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|seq| seq > 0)
    {
        return place.to_owned();
    }
    if let Some(raw_id) = place.strip_prefix("lines/")
        && raw_id
            .parse::<Uuid>()
            .is_ok_and(|id| format!("lines/{id}") == place)
    {
        return place.to_owned();
    }
    if let Some(rest) = place.strip_prefix("acknowledged/")
        && let Some((hash, tail)) = rest.split_once('/')
    {
        let valid_hash = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let valid_tail = tail.strip_prefix('v').is_some_and(|after_v| {
            after_v
                .strip_suffix("-visible")
                .or_else(|| after_v.strip_suffix("-hidden"))
                .is_some_and(|n| {
                    !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit())
                })
        });
        if valid_hash && valid_tail {
            return place.to_owned();
        }
    }
    "unrecognized_place".to_owned()
}

fn describe_stop(stop: &ReplayStop) -> String {
    match stop {
        ReplayStop::Unreadable { place, .. } => {
            let safe_place = sanitize_cli_place(place);
            format!(
                "unreadable journal line at `{safe_place}`; inspect `{safe_place}` in the bucket \
                 and run `oxi-auth-server acknowledge-journal-damage --place {safe_place} \
                 --note <incident>` only after verifying the incident"
            )
        }
        ReplayStop::TooShort {
            complete_since,
            copy_made_at,
        } => format!(
            "journal starts at {complete_since}, which is not before copy_made_at {copy_made_at}"
        ),
        ReplayStop::TwoLines { erasure } => {
            format!("journal has two conflicting lines for erasure {erasure}")
        }
    }
}

fn describe_ack_err(err: &AcknowledgeError) -> String {
    match err {
        AcknowledgeError::InvalidPlace(_) => {
            "invalid journal place; expected chain/<20 digits>, lines/<uuid>, or anchor/<20 digits>"
                .to_owned()
        }
        AcknowledgeError::InvalidNote => {
            "note must be non-empty, at most 256 bytes, and contain no control characters"
                .to_owned()
        }
        AcknowledgeError::NotDamaged(_) => {
            "the requested journal object is intact; refusing to acknowledge damage that is not \
             present"
                .to_owned()
        }
        AcknowledgeError::Storage(_) => "erasure journal storage error".to_owned(),
        AcknowledgeError::Damaged(_) => {
            "cannot seal or verify damage acknowledgement (damaged_journal_line)".to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn complete_journal() -> serde_json::Value {
        json!({
            "endpoint": "https://journal.east.example:9000",
            "region": "kz-east-1",
            "bucket": "oxi-auth-erasure-journal",
            "prefix": "auth/",
            "access_key_id": "srv-writer",
            "secret_access_key": "s3-super-secret-access-key-0123456789",
            "sites": {
                "database": "west-1",
                "journal": "east-1"
            },
            "lock": {
                "mode": "compliance",
                "at_least_days": 90
            },
            "keys": {
                "current": "j-2026-12",
                "all": {
                    "j-2026-12": "0123456789abcdef0123456789abcdef"
                }
            }
        })
    }

    #[test]
    fn journal_config_parses_and_never_leaks_secrets() {
        const SECRET: &str = include_str!("../../../tests/i18n/sentinel.txt");
        let path =
            std::env::temp_dir().join(format!("oxi-auth-journal-{}.json", std::process::id()));
        let complete = complete_journal();
        std::fs::write(&path, complete.to_string()).unwrap();
        let settings = load_journal_settings(&path, "db.west.example".to_owned()).unwrap();
        assert_eq!(settings.bucket, "oxi-auth-erasure-journal");
        assert_eq!(settings.prefix, "auth/");
        assert_eq!(settings.sites.database_host, "db.west.example");
        assert_eq!(settings.lock, Lock::Compliance { at_least_days: 90 });

        // Reject plain HTTP, same site, short signing key, non-trailing slash prefix, zero days.
        for (mut doc, expected_field) in [
            (
                {
                    let mut d = complete.clone();
                    d["endpoint"] = json!("http://journal.east.example:9000");
                    d
                },
                "endpoint",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["sites"]["journal"] = json!("WEST-1");
                    d
                },
                "sites.journal",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["prefix"] = json!("auth");
                    d
                },
                "prefix",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["lock"]["at_least_days"] = json!(0);
                    d
                },
                "lock.at_least_days",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["keys"]["all"]["j-2026-12"] = json!(SECRET);
                    d
                },
                "keys.all",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["keys"]["current"] = json!(SECRET);
                    d
                },
                "keys.current",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["secret_access_key"] = json!("");
                    d
                },
                "secret_access_key",
            ),
            (
                {
                    let mut d = complete.clone();
                    d["lock"] = json!({ "mode": "without" });
                    d["endpoint"] = json!(SECRET);
                    d
                },
                "endpoint",
            ),
        ] {
            if doc["secret_access_key"] != "" {
                doc["secret_access_key"] = json!(format!("{SECRET}{SECRET}{SECRET}{SECRET}"));
            }
            std::fs::write(&path, doc.to_string()).unwrap();
            let err = load_journal_settings(&path, "db.west.example".to_owned()).unwrap_err();
            assert!(err.contains(expected_field), "{expected_field}: {err}");
            assert!(
                !err.chars().any(|c| SECRET.contains(c)),
                "secret leaked in error: {err}"
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn people_code_falls_back_to_schema_name() {
        assert_eq!(people_code(None, "auth").unwrap().as_str(), "auth");
        assert_eq!(
            people_code(Some("reader"), "auth").unwrap().as_str(),
            "reader"
        );
        assert!(people_code(Some("Bad Code!"), "auth").is_err());
    }

    #[test]
    fn copy_made_at_rejects_future_timestamps() {
        let now = Utc::now();
        let past = (now - Duration::minutes(10)).to_rfc3339();
        let future = (now + Duration::minutes(5)).to_rfc3339();
        assert!(parse_copy_made_at(&past, now).is_ok());
        assert!(parse_copy_made_at(&now.to_rfc3339(), now).is_ok());
        let err = parse_copy_made_at(&future, now).unwrap_err();
        assert!(err.contains("future"), "{err}");
        assert!(parse_copy_made_at("not-a-timestamp", now).is_err());
    }
}
