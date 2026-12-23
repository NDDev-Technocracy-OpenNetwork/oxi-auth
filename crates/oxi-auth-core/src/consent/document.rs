//! Documents of a project: versions, languages, and which version counts.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::dossier::Statement;
use super::words::{Language, TextDigest, TextLink, VersionLabel};
use crate::code::Code;

/// A hundred years. A longer term is a mistake in the settings.
const MAX_TERM_DAYS: u32 = 36_525;

/// Which document. The same code in two organizations names two documents: the organizations are
/// different companies, and a person agrees with each of them on its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DocumentKey {
    /// `None` is a document of the project itself, common to all its organizations.
    pub organization: Option<Uuid>,
    pub code: Code,
}

/// A version in one language. Never changes: a corrected text is another version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Text {
    pub language: Language,
    pub digest: TextDigest,
    pub link: TextLink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    /// Order of publishing within the document: 1, 2, 3.
    pub number: i64,
    /// Name from the project.
    pub label: VersionLabel,
    pub in_force_from: DateTime<Utc>,
    /// Set by the project: whoever accepted an earlier version must accept again. Not set for a
    /// corrected misprint.
    pub accept_again: bool,
    /// How long an acceptance of this version lasts. `None` is until it is withdrawn.
    pub lasts_days: Option<u32>,
    pub texts: Vec<Text>,
}

impl Version {
    pub fn text(&self, language: &Language) -> Option<&Text> {
        self.texts.iter().find(|text| text.language == *language)
    }

    /// What accepting this version in this language at that moment says. `None` without such a text.
    pub(crate) fn accepted_at(&self, language: &Language, at: DateTime<Utc>) -> Option<Statement> {
        let text = self.text(language)?;
        Some(Statement::Accepted {
            version: self.number,
            language: text.language.clone(),
            digest: text.digest,
            lasts_until: self.ends_at(at),
        })
    }

    pub(super) fn ends_at(&self, given_at: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.lasts_days.map(|days| {
            Duration::try_days(days.into())
                .and_then(|term| given_at.checked_add_signed(term))
                .unwrap_or(DateTime::<Utc>::MAX_UTC)
        })
    }
}

/// What a project publishes. The number comes from the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVersion {
    pub label: VersionLabel,
    pub in_force_from: DateTime<Utc>,
    pub accept_again: bool,
    pub lasts_days: Option<u32>,
    pub texts: Vec<Text>,
}

/// A document with everything ever published, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    key: DocumentKey,
    versions: Vec<Version>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published<T> {
    /// To be written.
    New(T),
    /// The same was published before.
    Repeated(T),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PublishError {
    #[error("version `{0}` is already published with other content")]
    LabelTaken(VersionLabel),
    #[error("a version needs a text, one for a language")]
    Texts,
    #[error("a version cannot come into force before an earlier one")]
    BeforeEarlierVersion,
    #[error("the first version has nothing to correct, it is accepted anew")]
    FirstVersionCorrectsNothing,
    #[error("a term is 1 to {MAX_TERM_DAYS} days")]
    Term,
    #[error("version `{0}` does not exist")]
    NoSuchVersion(VersionLabel),
    #[error("version already has another text in `{0}`")]
    TextTaken(Language),
    #[error("stored versions do not follow each other")]
    BrokenDocument,
}

impl Document {
    pub const fn empty(key: DocumentKey) -> Self {
        Self {
            key,
            versions: Vec::new(),
        }
    }

    /// Read a stored document. The rules of publishing hold for it as well.
    pub fn load(key: DocumentKey, mut versions: Vec<Version>) -> Result<Self, PublishError> {
        versions.sort_by_key(|version| version.number);
        let mut document = Self::empty(key);
        for version in versions {
            let number = version.number;
            let again = NewVersion {
                label: version.label,
                in_force_from: version.in_force_from,
                accept_again: version.accept_again,
                lasts_days: version.lasts_days,
                texts: version.texts,
            };
            match document.publish(again)? {
                Published::New(version) if version.number == number => {
                    document.versions.push(version);
                }
                _ => return Err(PublishError::BrokenDocument),
            }
        }
        Ok(document)
    }

    pub const fn key(&self) -> &DocumentKey {
        &self.key
    }

    pub fn versions(&self) -> &[Version] {
        &self.versions
    }

    pub fn version(&self, number: i64) -> Option<&Version> {
        self.versions.iter().find(|v| v.number == number)
    }

    pub(crate) fn labelled(&self, label: &VersionLabel) -> Option<&Version> {
        self.versions.iter().find(|v| v.label == *label)
    }

    /// Check a new version. The caller writes it.
    pub fn publish(&self, new: NewVersion) -> Result<Published<Version>, PublishError> {
        let next_number = match self.versions.last() {
            Some(last) => last
                .number
                .checked_add(1)
                .ok_or(PublishError::BrokenDocument)?,
            None => 1,
        };
        let mut version = Version {
            number: next_number,
            label: new.label,
            in_force_from: new.in_force_from,
            accept_again: new.accept_again,
            lasts_days: new.lasts_days,
            texts: new.texts,
        };
        version.texts.sort_by(|a, b| a.language.cmp(&b.language));
        if let Some(known) = self.versions.iter().find(|v| v.label == version.label) {
            version.number = known.number;
            // A language may have been added since.
            let same_texts = version.texts.iter().all(|text| known.texts.contains(text));
            let unchanged = Version {
                texts: known.texts.clone(),
                ..version.clone()
            };
            return if unchanged == *known && same_texts && !version.texts.is_empty() {
                Ok(Published::Repeated(known.clone()))
            } else {
                Err(PublishError::LabelTaken(version.label))
            };
        }
        // The texts are sorted, so equal languages stand together.
        let twice = |pair: &[Text]| matches!(pair, [a, b] if a.language == b.language);
        if version.texts.is_empty() || version.texts.windows(2).any(twice) {
            return Err(PublishError::Texts);
        }
        if version
            .lasts_days
            .is_some_and(|days| !(1..=MAX_TERM_DAYS).contains(&days))
        {
            return Err(PublishError::Term);
        }
        match self.versions.last() {
            None if !version.accept_again => Err(PublishError::FirstVersionCorrectsNothing),
            Some(last) if version.in_force_from < last.in_force_from => {
                Err(PublishError::BeforeEarlierVersion)
            }
            _ => Ok(Published::New(version)),
        }
    }

    /// Check a translation that was finished later. It belongs to the same version, so nobody is
    /// asked again.
    pub fn add_text(
        &self,
        label: &VersionLabel,
        text: Text,
    ) -> Result<Published<(i64, Text)>, PublishError> {
        let version = self
            .versions
            .iter()
            .find(|v| v.label == *label)
            .ok_or_else(|| PublishError::NoSuchVersion(label.clone()))?;
        match version.text(&text.language) {
            None => Ok(Published::New((version.number, text))),
            Some(known) if *known == text => Ok(Published::Repeated((version.number, text))),
            Some(_) => Err(PublishError::TextTaken(text.language)),
        }
    }

    /// The version to show.
    pub fn current(&self, now: DateTime<Utc>) -> Option<&Version> {
        self.versions.iter().rfind(|v| v.in_force_from <= now)
    }

    /// The oldest version whose acceptance still counts. Zero while nothing is in force.
    pub(super) fn oldest_that_counts(&self, now: DateTime<Utc>) -> i64 {
        self.versions
            .iter()
            .rfind(|v| v.accept_again && v.in_force_from <= now)
            .map_or(0, |v| v.number)
    }
}
