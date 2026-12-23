//! What one row of the ledger proves.

use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;

use super::document::{Document, DocumentKey};
use super::dossier::{Entry, Speaker, Statement};
use super::words::{Language, TextDigest, TextLink, VersionLabel};
use crate::code::Code;

/// Which text was accepted, in which language, when, how, and by whom: the person or somebody who
/// decides for them. It names nobody and no dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proof {
    pub document: DocumentKey,
    pub version: VersionLabel,
    pub language: Language,
    pub digest: TextDigest,
    pub link: TextLink,
    pub accepted_at: DateTime<Utc>,
    /// Set when it was accepted before the account.
    pub linked_at: Option<DateTime<Utc>>,
    pub method: Code,
    /// Basis and end of the representation, when somebody decided for the person.
    pub representation: Option<(Code, DateTime<Utc>)>,
    pub lasts_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProofError {
    #[error("a withdrawal has no text")]
    Withdrawal,
    #[error("the row is about another document")]
    OtherDocument,
    /// Somebody has changed the published text after it was accepted.
    #[error("the published text is not the accepted one")]
    TextDiffers,
}

impl Proof {
    pub fn of(entry: &Entry, document: &Document) -> Result<Self, ProofError> {
        let Statement::Accepted {
            version,
            language,
            digest,
            lasts_until,
        } = &entry.statement
        else {
            return Err(ProofError::Withdrawal);
        };
        if entry.document != *document.key() {
            return Err(ProofError::OtherDocument);
        }
        let published = document.version(*version).ok_or(ProofError::TextDiffers)?;
        let text = published
            .text(language)
            .filter(|text| text.digest == *digest)
            .ok_or(ProofError::TextDiffers)?;
        Ok(Self {
            document: entry.document.clone(),
            version: published.label.clone(),
            language: language.clone(),
            digest: *digest,
            link: text.link.clone(),
            accepted_at: entry.at,
            linked_at: entry.linked_at,
            method: entry.method.clone(),
            representation: match &entry.speaker {
                Speaker::Person => None,
                Speaker::Representative { basis, until, .. } => Some((basis.clone(), *until)),
            },
            lasts_until: *lasts_until,
        })
    }

    /// Whether these bytes are the accepted text.
    pub fn is_of(&self, text: &[u8]) -> bool {
        TextDigest::of(text) == self.digest
    }
}
