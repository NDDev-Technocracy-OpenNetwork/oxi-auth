//! What the last import wrote about a person.

use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use super::{ImportedState, MembershipHere, MembershipTerms, Standing};
use crate::contact::Contact;
use crate::error::{AuthError, AuthResult};
use crate::people::{EntranceUse, StoredContact};
use crate::rights::{MembershipStatus, PersonStatus};
use crate::secret::SecretString;

const CONTEXT: &str = "oxi-auth.import.v1";

/// Makes digests of what an import wrote. The salt of the server goes in, so a copy of the
/// database alone does not tell an address or an old name the person has removed since.
#[derive(Clone)]
pub struct ImportKey {
    mac: Hmac<Sha256>,
    id: String,
}

impl fmt::Debug for ImportKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImportKey([REDACTED])")
    }
}

impl ImportKey {
    /// Every import of one move needs the same salt.
    pub fn new(server_salt: &SecretString) -> AuthResult<Self> {
        if server_salt.is_empty() {
            return Err(AuthError::InvalidConfig("the salt is empty".to_owned()));
        }
        let mac = Hmac::<Sha256>::new_from_slice(server_salt.expose_secret().as_bytes())
            .map_err(|e| AuthError::InvalidConfig(format!("import key: {e}")))?;
        let id = digest(mac.clone(), &[b"id"]);
        Ok(Self { mac, id })
    }

    pub(super) fn id(&self) -> &str {
        &self.id
    }

    /// The person is part of it: the same value at two people gives two digests.
    fn of(&self, person: Uuid, part: &str, value: &str) -> String {
        let parts = [part.as_bytes(), person.as_bytes(), value.as_bytes()];
        digest(self.mac.clone(), &parts)
    }

    pub(super) fn name(&self, person: Uuid, name: &str) -> String {
        self.of(person, "name", name)
    }

    /// A new number of the same password counts as a change: old tokens go by it.
    pub(super) fn password(
        &self,
        person: Uuid,
        marked: &SecretString,
        version: Option<u64>,
    ) -> String {
        let version = version.map_or_else(String::new, |version| version.to_string());
        let value = SecretString::new(format!("{version}:{}", marked.expose_secret()));
        self.of(person, "password", value.expose_secret())
    }

    pub(super) fn contact(&self, person: Uuid, contact: &Contact) -> String {
        self.of(person, contact.kind().as_str(), contact.key())
    }
}

fn digest(mut mac: Hmac<Sha256>, parts: &[&[u8]]) -> String {
    mac.update(CONTEXT.as_bytes());
    for part in parts {
        // The length keeps two parts from flowing into each other.
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    hex::encode(mac.finalize().into_bytes())
}

/// One row next to the person. It goes away with an erasure and when the move is finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Written {
    /// Which salt the digests were made with.
    pub(super) key: String,
    pub(super) state: ImportedState,
    pub(super) name: Option<String>,
    pub(super) locale: Option<String>,
    pub(super) password: Option<WrittenPassword>,
    /// By the digest of the address.
    pub(super) contacts: BTreeMap<String, WrittenContact>,
    /// Digest of the main address of each kind.
    pub(super) main: BTreeMap<String, String>,
    pub(super) memberships: BTreeMap<Uuid, MembershipTerms>,
    /// Security epoch of the person after the import. Another one means that all sessions were
    /// ended here since, so a session of the older system does not open one any more.
    pub(super) epoch: u64,
}

impl Written {
    /// Whether nobody has ended all sessions of the person here since the import.
    pub const fn is_still_signed_in(&self, epoch: u64) -> bool {
        self.epoch == epoch
    }

    /// Whether these digests were computed under `key`.
    pub fn matches_key(&self, key: &ImportKey) -> bool {
        self.key == key.id()
    }

    /// Whether status, display name, and locale still match what the import wrote (only active and
    /// blocked records can be rolled back).
    pub fn matches_profile(
        &self,
        key: &ImportKey,
        person_id: Uuid,
        status: PersonStatus,
        display_name: Option<&str>,
        locale: Option<&str>,
    ) -> bool {
        let state_ok = matches!(
            (self.state, status),
            (ImportedState::Active, PersonStatus::Active)
                | (ImportedState::Blocked, PersonStatus::Blocked)
        );
        if !state_ok {
            return false;
        }
        let name_digest = display_name.map(|name| key.name(person_id, name));
        name_digest == self.name && locale == self.locale.as_deref()
    }

    /// Whether the stored password still matches the imported password state (unmodified and still
    /// carrying the `imported:` prefix when present).
    pub fn matches_password(&self, current_version: Option<u64>, is_imported_hash: bool) -> bool {
        match (&self.password, current_version) {
            (None, None) => true,
            (Some(written), Some(version)) => is_imported_hash && version == written.version,
            _ => false,
        }
    }

    /// Whether the person's current contacts, standings, and primary flags still match what the
    /// import wrote with zero additions, removals, confirmations, or pending removals.
    pub fn matches_contacts(
        &self,
        key: &ImportKey,
        person_id: Uuid,
        current: &[StoredContact],
    ) -> bool {
        let mut seen = BTreeMap::new();
        let mut main = BTreeMap::new();
        for stored in current {
            if stored.leaves_at.is_some() {
                return false;
            }
            let standing = match (stored.used_for, stored.verified_at.is_some()) {
                (EntranceUse::SignIn, true) => WrittenContact::Proved,
                (EntranceUse::AwaitsProof, false) => WrittenContact::Typed,
                (EntranceUse::Former, true) => WrittenContact::Former,
                _ => return false,
            };
            let digest = key.contact(person_id, &stored.contact);
            if seen.insert(digest.clone(), standing).is_some() {
                return false;
            }
            if stored.is_primary
                && main
                    .insert(stored.contact.kind().as_str().to_owned(), digest)
                    .is_some()
            {
                return false;
            }
        }
        seen == self.contacts && main == self.main
    }

    /// Whether all memberships and active permanent role assignments still match what the import
    /// wrote with no local edits or temporary grants.
    pub fn matches_memberships(&self, current: &BTreeMap<Uuid, MembershipHere>) -> bool {
        if current.len() != self.memberships.len() {
            return false;
        }
        self.memberships.iter().all(|(tenant_id, expected)| {
            current.get(tenant_id).is_some_and(|here| {
                here.status != MembershipStatus::Ended
                    && !here.has_own_roles
                    && here.terms == *expected
            })
        })
    }
}

/// The version and not the hash says whether the password was changed here: the first sign-in
/// replaces an imported hash with an own one of the same password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WrittenPassword {
    pub digest: String,
    pub version: u64,
}

/// What an address was when the import wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WrittenContact {
    Proved,
    Typed,
    Former,
}

impl From<&Standing> for WrittenContact {
    fn from(standing: &Standing) -> Self {
        match standing {
            Standing::Proved { .. } => Self::Proved,
            Standing::Typed => Self::Typed,
            Standing::Former { .. } => Self::Former,
        }
    }
}
