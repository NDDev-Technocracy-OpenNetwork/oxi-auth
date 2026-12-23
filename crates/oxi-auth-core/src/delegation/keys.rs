//! Names the project gives to its subjects, states and commands.

use std::fmt;

use serde::{Serialize, Serializer};
use thiserror::Error;
use uuid::Uuid;

use crate::rights::PlacePath;

/// Why a name given by the project cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    #[error("a key is 32 bytes written as 64 lowercase hexadecimal digits")]
    NotADigest,
    #[error("a subject kind is 1 to 64 lowercase ASCII letters, digits, '.', '_' or '-'")]
    BadKind,
    #[error("a subject id is 1 to 128 ASCII letters, digits, '.', ':', '_' or '-'")]
    BadId,
}

/// Exactly 32 bytes: a digest of something the project keeps. Neither a name nor an address
/// fits in. A digest of personal data is still personal data and must not be used.
macro_rules! digest_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl From<[u8; 32]> for $name {
            fn from(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = KeyError;

            fn try_from(text: &str) -> Result<Self, KeyError> {
                if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
                    return Err(KeyError::NotADigest);
                }
                let mut bytes = [0; 32];
                hex::decode_to_slice(text, &mut bytes).map_err(|_| KeyError::NotADigest)?;
                Ok(Self(bytes))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }
    };
}

digest_key!(
    /// A state of the subject, such as the SHA-256 of its manifest. The project finds the
    /// content by this key, so the content is stored before the receipt is asked for.
    StateKey
);

digest_key!(
    /// One command of the project. A retry carries the same key, a new intention a new one.
    CommandKey
);

/// What the work is about, named by the project: a trial of a case, for example.
///
/// The characters leave no room for an address, a name in words or a phone with a plus.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SubjectKey {
    organization: Uuid,
    place: Uuid,
    kind: String,
    id: String,
}

/// Names that go to delegations, receipts, and the audit log.
pub(crate) fn check_subject_names(kind: &str, id: &str) -> Result<(), KeyError> {
    let plain = |byte: u8| byte.is_ascii_digit() || b"._-".contains(&byte);
    let in_kind = |byte: u8| plain(byte) || byte.is_ascii_lowercase();
    let in_id = |byte: u8| plain(byte) || byte.is_ascii_alphabetic() || byte == b':';
    if !(1..=64).contains(&kind.len()) || !kind.bytes().all(in_kind) {
        return Err(KeyError::BadKind);
    }
    if !(1..=128).contains(&id.len()) || !id.bytes().all(in_id) {
        return Err(KeyError::BadId);
    }
    Ok(())
}

impl SubjectKey {
    pub fn new(path: &PlacePath, kind: String, id: String) -> Result<Self, KeyError> {
        check_subject_names(&kind, &id)?;
        Ok(Self {
            organization: path.root(),
            place: path.place(),
            kind,
            id,
        })
    }

    pub fn organization(&self) -> Uuid {
        self.organization
    }

    pub fn place(&self) -> Uuid {
        self.place
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}
