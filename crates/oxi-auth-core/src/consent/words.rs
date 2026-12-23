//! Small checked values: versions, languages, digests and links.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::code::NotACode;

const MAX_WORD_CHARS: usize = 64;
const MAX_LINK_CHARS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WordError {
    #[error(transparent)]
    Code(#[from] NotACode),
    #[error("a version has 1 to {MAX_WORD_CHARS} of `a-z`, `0-9`, `.`, `_`, `-`")]
    VersionLabel,
    #[error("a language is a tag such as `kk` or `kk-Cyrl`")]
    Language,
    #[error("a digest is 32 bytes in base64url without padding")]
    Digest,
    #[error("a link has up to {MAX_LINK_CHARS} visible ASCII characters")]
    Link,
}

/// Text that is checked when it is made and when it is read back.
macro_rules! checked_text {
    ($(#[$doc:meta])* $name:ident, $error:expr, $check:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, WordError> {
                let text = text.into();
                let check: fn(&str) -> bool = $check;
                if check(&text) { Ok(Self(text)) } else { Err($error) }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = WordError;

            fn try_from(text: String) -> Result<Self, WordError> {
                Self::new(text)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

checked_text!(
    /// Name a project gives to a version: `3`, `2.1`, `2026-12-01`.
    VersionLabel,
    WordError::VersionLabel,
    |text| {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c);
        !text.is_empty() && text.len() <= MAX_WORD_CHARS && text.chars().all(allowed)
    }
);

checked_text!(
    /// Language of a text, a BCP 47 tag.
    Language,
    WordError::Language,
    |text| {
        let mut parts = text.split('-');
        let primary = parts.next().unwrap_or_default();
        (2..=3).contains(&primary.len())
            && primary.chars().all(|c| c.is_ascii_lowercase())
            && text.len() <= 35
            && parts.all(|part| {
                (2..=8).contains(&part.len()) && part.chars().all(|c| c.is_ascii_alphanumeric())
            })
    }
);

checked_text!(
    /// Where the text can be read: an address or a key in the storage of the project.
    TextLink,
    WordError::Link,
    |text| {
        !text.is_empty()
            && text.len() <= MAX_LINK_CHARS
            && text.chars().all(|c| c.is_ascii_graphic())
    }
);

/// SHA-256 of the exact bytes a person was shown.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TextDigest([u8; 32]);

impl TextDigest {
    pub fn of(text: &[u8]) -> Self {
        Self(Sha256::digest(text).into())
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<String> for TextDigest {
    type Error = WordError;

    fn try_from(text: String) -> Result<Self, WordError> {
        if text.len() != 43 {
            return Err(WordError::Digest);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| WordError::Digest)?;
        bytes.try_into().map(Self).map_err(|_| WordError::Digest)
    }
}

impl From<TextDigest> for String {
    fn from(digest: TextDigest) -> Self {
        digest.to_string()
    }
}

impl fmt::Display for TextDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for TextDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TextDigest({self})")
    }
}
