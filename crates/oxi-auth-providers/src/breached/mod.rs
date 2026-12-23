#![doc = include_str!("README.md")]

mod collect;
mod file;
mod format;

use oxi_auth_core::ports::{BreachChecker, BreachListKind, BreachLookup};
use oxi_auth_core::{AuthError, AuthResult, SecretString};

pub use collect::{CollectOptions, CollectProgress, DEFAULT_RANGE_URL, collect};
pub use file::{BreachedPasswordFile, write_breached_password_file};
pub use format::{BreachFileError, BreachFileInfo, FORMAT_VERSION, ListSource, TOTAL_RANGES};

use sha1::{Digest, Sha1};

/// Key of a password in the filter: the first 64 bits of its SHA-1, the hash the public list uses.
pub fn password_key(password: &SecretString) -> u64 {
    key_of_digest(&Sha1::digest(password.expose_secret().as_bytes()).into())
}

fn key_of_digest(digest: &[u8; 20]) -> u64 {
    let [a, b, c, d, e, f, g, h, ..] = *digest;
    u64::from_be_bytes([a, b, c, d, e, f, g, h])
}

impl BreachChecker for BreachedPasswordFile {
    async fn lookup(&self, password: &SecretString) -> AuthResult<BreachLookup> {
        Ok(if self.contains_key(password_key(password)) {
            BreachLookup::Listed
        } else {
            BreachLookup::NotListed
        })
    }

    fn list_kind(&self) -> BreachListKind {
        self.info().kind
    }
}

impl From<BreachFileError> for AuthError {
    fn from(err: BreachFileError) -> Self {
        Self::InvalidConfig(err.to_string())
    }
}
