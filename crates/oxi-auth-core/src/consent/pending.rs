//! Consent before there is an account.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::decide::Acceptance;
use super::document::{Document, DocumentKey};
use super::dossier::{Speaker, Statement};
use super::refusal::Refusal;
use super::words::WordError;
use crate::code::Code;
use crate::secret::{ct_eq_bytes, domain_hash_hex, random_bytes};

const KEY_CONTEXT: &str = "oxi-auth.pending-consent.v1";
const SECRET_BYTES: usize = 32;
/// Unpadded base64url encoding of 32 bytes is always 43 ASCII characters.
const SECRET_ENCODED_BYTES: usize = 43;
/// A registration may be finished on another day. A consent nobody has claimed for a month
/// belongs to somebody who has left.
pub const MAX_PENDING_DAYS: i64 = 30;
/// A stranger may write here, so there is an end to it.
pub const MAX_PENDING_ENTRIES: usize = 32;

/// Random secret of a registration that is not finished. Whoever has it claims the consent.
///
/// It stays with that very registration: in the state of its form, not in a cookie the next person
/// at the same computer would inherit.
pub struct PendingSecret(Zeroizing<String>);

impl PendingSecret {
    pub fn generate() -> Self {
        let bytes = Zeroizing::new(random_bytes(SECRET_BYTES));
        Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes)))
    }

    /// Read what the browser or the phone has sent.
    pub fn parse(text: &str) -> Result<Self, WordError> {
        if text.len() != SECRET_ENCODED_BYTES {
            return Err(WordError::Digest);
        }
        match URL_SAFE_NO_PAD.decode(text).map(Zeroizing::new) {
            Ok(bytes) if bytes.len() == SECRET_BYTES => Ok(Self(Zeroizing::new(text.to_owned()))),
            _ => Err(WordError::Digest),
        }
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// What the storage keeps instead of the secret.
    pub fn key(&self) -> PendingKey {
        PendingKey(domain_hash_hex(KEY_CONTEXT, self.0.as_bytes()))
    }
}

impl fmt::Debug for PendingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingSecret(..)")
    }
}

/// Digest of a [`PendingSecret`]. A copy of the database does not help to claim anything.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PendingKey(String);

impl PendingKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Key read from the storage.
    pub fn from_storage(key: String) -> Self {
        Self(key)
    }
}

/// One acceptance that waits for its account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEntry {
    pub request: Uuid,
    pub document: DocumentKey,
    pub at: DateTime<Utc>,
    pub method: Code,
    pub statement: Statement,
}

/// Everything accepted under one secret. It disappears as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub key: PendingKey,
    /// The first moment it can no longer be claimed. Later acceptances do not move it.
    pub expires_at: DateTime<Utc>,
    pub entries: Vec<PendingEntry>,
}

impl Pending {
    /// Begin with nothing accepted. The project says how long an unfinished registration waits.
    pub fn begin(key: PendingKey, now: DateTime<Utc>, waits: Duration) -> Result<Self, Refusal> {
        if waits <= Duration::zero() || waits > Duration::days(MAX_PENDING_DAYS) {
            return Err(Refusal::PendingTerm);
        }
        let expires_at = now.checked_add_signed(waits).ok_or(Refusal::PendingTerm)?;
        Ok(Self {
            key,
            expires_at,
            entries: Vec::new(),
        })
    }

    pub fn is_over(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    pub(super) fn opens_with(&self, secret: &PendingSecret) -> bool {
        ct_eq_bytes(self.key.0.as_bytes(), secret.key().0.as_bytes())
    }

    /// Accept a document for oneself. Somebody who decides for a child signs in first: there must be
    /// a dossier to name.
    pub fn accept(
        &self,
        secret: &PendingSecret,
        document: &Document,
        asked: &Acceptance,
        now: DateTime<Utc>,
    ) -> Result<PendingAcceptance, Refusal> {
        if !self.opens_with(secret) || self.is_over(now) {
            return Err(Refusal::NothingPending);
        }
        if let Some(org) = document.key().organization
            && self.entries.iter().any(|entry| {
                entry
                    .document
                    .organization
                    .is_some_and(|other| other != org)
            })
        {
            return Err(Refusal::NothingPending);
        }
        if asked.speaker != Speaker::Person {
            return Err(Refusal::RepresentativeWithoutAccount);
        }
        if let Some(known) = self.entries.iter().find(|e| e.request == asked.request) {
            return if asked.says(
                &known.document,
                &known.method,
                &known.statement,
                document.key(),
            ) {
                Ok(PendingAcceptance::Repeated(known.clone()))
            } else {
                Err(Refusal::RequestTaken)
            };
        }
        if self.entries.len() >= MAX_PENDING_ENTRIES {
            return Err(Refusal::TooManyPending);
        }
        Ok(PendingAcceptance::New(PendingEntry {
            request: asked.request,
            document: document.key().clone(),
            at: now,
            method: asked.method.clone(),
            statement: asked.statement(document, now)?,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAcceptance {
    /// To be written.
    New(PendingEntry),
    Repeated(PendingEntry),
}
