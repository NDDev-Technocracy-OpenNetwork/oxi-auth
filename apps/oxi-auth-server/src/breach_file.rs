//! The file of breached passwords: loading it at startup, collecting it, and checking it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use clap::{Args, Subcommand};
use oxi_auth_core::SecretString;
use oxi_auth_core::password::{PasswordGate, normalize_password_nfc};
use oxi_auth_core::ports::{BreachListKind, DynBreachChecker};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_providers::BreachedPasswordFile;
use oxi_auth_providers::breached::{
    BreachFileInfo, CollectOptions, DEFAULT_RANGE_URL, ListSource, TOTAL_RANGES, collect,
    password_key, write_breached_password_file,
};

use crate::ServerConfig;

/// Seen in breaches this many times or more.
const DEFAULT_THRESHOLD: u32 = 100;
const PROGRESS_STEP_RANGES: u32 = 4096;

#[derive(Subcommand, Debug)]
pub enum BreachFileCommand {
    /// Collect the public Pwned Passwords list into a file. Run the same command again to continue
    /// after an interruption. The whole list is about 84 GB of traffic; see the module description.
    Collect(CollectArgs),
    /// Read a file exactly as the server does and print what it is.
    Check {
        #[arg(long)]
        file: PathBuf,
    },
    /// Make a tiny file marked as a test list from passwords written one per line.
    TestList {
        #[arg(long)]
        passwords: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args, Debug)]
pub struct CollectArgs {
    /// Directory for the collected parts, about 1 GB. It can be removed when the file is ready.
    #[arg(long)]
    work_dir: PathBuf,
    #[arg(long)]
    out: PathBuf,
    /// Keep a password seen in breaches at least this many times.
    #[arg(long, default_value_t = DEFAULT_THRESHOLD, value_parser = clap::value_parser!(u32).range(1..))]
    threshold: u32,
    /// Requests per second, never exceeded.
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
    rate: u32,
    /// Collect only this many first parts of the list, for a trial. A server refuses such a file.
    #[arg(long, default_value_t = TOTAL_RANGES, value_parser = clap::value_parser!(u32).range(1..=i64::from(TOTAL_RANGES)))]
    parts: u32,
    #[arg(long, default_value = DEFAULT_RANGE_URL)]
    range_url: String,
}

/// Load the file and combine it with the own short list. No file means no server.
pub fn load_password_gate(cfg: &ServerConfig) -> Result<PasswordGate, String> {
    let path = cfg.breach_file.as_deref().ok_or_else(|| {
        "refusing to start without OXI_AUTH_BREACH_FILE: new passwords could not be checked for breaches"
            .to_owned()
    })?;
    let file = open(path)?;
    // Strict residency profiles redact every free-text log message, and the delivery has to be
    // verifiable there too. The line describes the file only.
    eprintln!("{}", describe(file.info()));
    if file.info().kind == BreachListKind::Test {
        tracing::warn!(
            name: "breach_test_list",
            target: "oxi_auth.lifecycle",
            error_category = "config",
            "breached passwords are checked against a test list that protects nobody"
        );
    }
    let weak = WeakPasswordList::builtin()
        .with_project_words(std::iter::once(&cfg.service_name).chain(&cfg.password_words));
    let gate = PasswordGate::new(Arc::from(DynBreachChecker::new_box(file)), weak);
    match cfg.password_min_length {
        None => Ok(gate),
        Some(min_chars) => gate
            .with_min_chars(min_chars)
            .map_err(|e| format!("OXI_AUTH_PASSWORD_MIN_LENGTH: {e}")),
    }
}

fn open(path: &Path) -> Result<BreachedPasswordFile, String> {
    BreachedPasswordFile::open(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn describe(info: &BreachFileInfo) -> serde_json::Value {
    let mut line = serde_json::json!({
        "breached_passwords": {
            "list": match info.kind {
                BreachListKind::Production => "production",
                BreachListKind::Test => "test",
            },
            "collected_at": info.collected_at,
            "threshold": info.threshold,
            "entries": info.entries,
            "file_bytes": info.file_bytes,
            "sha256": info.sha256,
        }
    });
    if info.kind == BreachListKind::Test {
        line["breached_passwords"]["warning"] =
            "test list: leaked passwords are NOT rejected, never use it in production".into();
    }
    line
}

pub async fn run(command: &BreachFileCommand) -> Result<(), String> {
    match command {
        BreachFileCommand::Collect(args) => run_collect(args).await,
        BreachFileCommand::Check { file } => {
            println!("{}", describe(open(file)?.info()));
            Ok(())
        }
        BreachFileCommand::TestList { passwords, out } => {
            let raw = std::fs::read_to_string(passwords)
                .map_err(|e| format!("failed reading {}: {e}", passwords.display()))?;
            let source = ListSource {
                kind: BreachListKind::Test,
                source: "test list".to_owned(),
                collected_at: chrono::DateTime::UNIX_EPOCH,
                threshold: 1,
                ranges: 0,
            };
            let keys = raw
                .lines()
                .filter(|line| !line.is_empty())
                .map(|line| {
                    Ok(password_key(&normalize_password_nfc(&SecretString::new(
                        line,
                    ))?))
                })
                .collect::<Result<Vec<_>, oxi_auth_core::AuthError>>()
                .map_err(|e| e.to_string())?;
            let digest =
                write_breached_password_file(out, &source, keys).map_err(|e| e.to_string())?;
            println!("{digest}");
            Ok(())
        }
    }
}

async fn run_collect(args: &CollectArgs) -> Result<(), String> {
    let options = CollectOptions {
        range_url: args.range_url.clone(),
        work_dir: args.work_dir.clone(),
        out: args.out.clone(),
        threshold: args.threshold,
        requests_per_second: args.rate,
        ranges: args.parts,
        retry_pause: Duration::from_secs(1),
    };
    let digest = collect(&options, Utc::now(), |progress| {
        if progress.ranges_done.is_multiple_of(PROGRESS_STEP_RANGES)
            || progress.ranges_done == progress.ranges_total
        {
            eprintln!(
                "{} of {} parts, {} entries",
                progress.ranges_done, progress.ranges_total, progress.entries
            );
        }
    })
    .await
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({ "file": args.out, "sha256": digest })
    );
    Ok(())
}
