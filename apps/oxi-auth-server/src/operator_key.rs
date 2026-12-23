//! `operator-key`: keys of the role Operator. Nothing else issues, replaces, or revokes them.
//!
//! The text of a key never goes to the output: a terminal keeps it, and so does the history of an
//! agent. It is written to a new file that only its owner reads, for the keyring of the operator.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use clap::{Args, Subcommand};
use oxi_auth_core::access_key::{DoorState, Holder, IssuedKey, KeyRow, MAX_OVERLAP_DAYS, Purpose};
use oxi_auth_core::ports::{AccessKeyStore, KeyActor, NewKeyRequest};
use oxi_auth_core::{AuthResult, SystemClock};
use oxi_auth_pg::PgAuthStore;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Subcommand, Debug)]
pub enum OperatorKeyCommand {
    /// Issue a key. At most two work at once.
    Issue(NewKeyArgs),
    /// Issue a key instead of another one, which works for a while longer.
    Replace {
        /// The old key: its beginning as `list` shows it, or its id.
        #[arg(long)]
        key: String,

        /// How long the old key still works. 0 revokes it at once, as after a leak.
        #[arg(
            long,
            default_value_t = 24,
            value_parser = clap::value_parser!(i64).range(0..=MAX_OVERLAP_DAYS * 24)
        )]
        overlap_hours: i64,

        #[command(flatten)]
        new: NewKeyArgs,
    },
    /// Revoke a key. It stops working on the next call and never works again.
    Revoke {
        /// Its beginning as `list` shows it, or its id.
        #[arg(long)]
        key: String,
    },
    /// Show all keys, without anything to sign in with.
    List,
}

#[derive(Args, Debug)]
pub struct NewKeyArgs {
    /// New file for the text of the key, readable only by its owner. Must not exist.
    #[arg(long)]
    key_file: PathBuf,

    /// How many days the key works.
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(i64).range(1..=3650))]
    days: i64,
}

pub async fn run(store: &PgAuthStore, command: &OperatorKeyCommand) -> Result<Value, String> {
    let now = Utc::now();
    match command {
        OperatorKeyCommand::Issue(new) => {
            let file = KeyFile::create(&new.key_file)?;
            let issued = store
                .issue_access_key(request(new, now), &SystemClock)
                .await;
            file.keep(issued)
        }
        OperatorKeyCommand::Replace {
            key,
            overlap_hours,
            new,
        } => {
            let old = find(store, key).await?;
            let file = KeyFile::create(&new.key_file)?;
            let overlap = Duration::hours(*overlap_hours);
            let issued = store
                .replace_access_key(old.id, overlap, request(new, now), &SystemClock)
                .await;
            file.keep(issued)
        }
        OperatorKeyCommand::Revoke { key } => {
            let id = find(store, key).await?.id;
            let first = store
                .revoke_access_key(Holder::Operator, id, KeyActor::System, &SystemClock)
                .await
                .map_err(|e| e.to_string())?;
            let keys = keys(store).await?;
            Ok(json!({
                "revoked": true,
                "revoked_before": !first,
                "key": id,
                "door_open": DoorState::of(&keys, Utc::now()).is_open(),
            }))
        }
        OperatorKeyCommand::List => {
            let keys = keys(store).await?;
            let shown: Vec<Value> = keys.iter().map(|key| describe(key, now)).collect();
            Ok(json!({ "keys": shown, "door_open": DoorState::of(&keys, now).is_open() }))
        }
    }
}

fn request(new: &NewKeyArgs, now: DateTime<Utc>) -> NewKeyRequest {
    NewKeyRequest {
        holder: Holder::Operator,
        expires_at: Some(now + Duration::days(new.days)),
        by: KeyActor::System,
    }
}

async fn keys(store: &PgAuthStore) -> Result<Vec<KeyRow>, String> {
    store
        .keys_of(Holder::Operator)
        .await
        .map_err(|e| e.to_string())
}

/// A whole key is refused here on purpose: its text does not belong into a command line.
async fn find(store: &PgAuthStore, named: &str) -> Result<KeyRow, String> {
    keys(store)
        .await?
        .into_iter()
        .find(|key| {
            named == key.code.as_str()
                || named == key.code.shown(Purpose::Operator)
                || Uuid::parse_str(named).is_ok_and(|id| id == key.id)
        })
        .ok_or_else(|| "there is no such key; `operator-key list` shows them".to_owned())
}

fn describe(key: &KeyRow, now: DateTime<Utc>) -> Value {
    json!({
        "id": key.id,
        "begins_with": key.code.shown(Purpose::Operator),
        "state": key.state(now),
        "created_at": key.created_at,
        "expires_at": key.expires_at,
        "revoked_at": key.revoked_at,
        "last_used_at": key.last_used_at,
    })
}

/// Made before the key: a key whose text cannot be written down would work for nobody.
struct KeyFile<'a> {
    path: &'a Path,
    file: File,
}

impl<'a> KeyFile<'a> {
    fn create(path: &'a Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        Ok(Self { path, file })
    }

    fn keep(mut self, issued: AuthResult<IssuedKey>) -> Result<Value, String> {
        let issued = issued.map_err(|e| {
            // Ours and still empty.
            let _ = std::fs::remove_file(self.path);
            e.to_string()
        })?;
        let text = issued.key.text.expose_secret();
        self.file
            .write_all(text.as_bytes())
            .and_then(|()| self.file.sync_all())
            .map_err(|e| {
                format!(
                    "the key {} works, but its text is lost: {}: {e}; revoke it",
                    issued.row.id,
                    self.path.display()
                )
            })?;
        let mut told = describe(&issued.row, issued.row.created_at);
        told["key_file"] = json!(self.path);
        Ok(told)
    }
}
