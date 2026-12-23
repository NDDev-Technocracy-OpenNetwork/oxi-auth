//! What the project has to say about its journal.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use oxi_auth_core::SecretString;
use url::Url;

/// Shorter keys can be guessed.
pub(crate) const MIN_KEY_BYTES: usize = 32;

/// Where the journal is and how it is reached.
#[derive(Clone)]
pub struct Settings {
    /// `https` only: the lines and the access key do not travel in the clear.
    pub endpoint: Url,
    pub region: String,
    pub bucket: String,
    /// Start of every name in the bucket, such as `reader/`. Empty when the bucket has nothing else.
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    /// Replaces the public authorities with the one of an internal storage.
    pub trusted_ca_file: Option<PathBuf>,
    pub sites: Sites,
    pub lock: Lock,
    pub keys: SigningKeys,
}

/// Which machine is which. These are names of machines or sites, chosen by whoever runs them, and
/// not addresses: two containers next to each other have different addresses and are lost together.
#[derive(Debug, Clone)]
pub struct Sites {
    /// Where the database lives, such as `west-1`.
    pub database: String,
    /// Where the journal lives. The same name is refused.
    pub journal: String,
    /// Host of the database as in its connection string. A storage at the same address is refused.
    pub database_host: String,
}

/// What keeps a line from being destroyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// The bucket keeps every version for at least so many days, and nobody can shorten it.
    Compliance { at_least_days: u32 },
    /// Nothing does. Whoever can delete a line together with its link can hide an erasure, and the
    /// journal says so at every start.
    Without,
}

/// Keys that sign the lines, by name. A new key becomes the current one, and the former ones stay
/// for as long as there are lines they have signed.
#[derive(Clone)]
pub struct SigningKeys {
    pub current: String,
    pub all: BTreeMap<String, SecretString>,
}

impl SigningKeys {
    pub fn one(name: impl Into<String>, secret: SecretString) -> Self {
        let name = name.into();
        Self {
            current: name.clone(),
            all: BTreeMap::from([(name, secret)]),
        }
    }
}

impl fmt::Debug for SigningKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeys")
            .field("current", &self.current)
            .field("names", &self.all.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("endpoint", &self.endpoint.as_str())
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("sites", &self.sites)
            .field("lock", &self.lock)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}
