//! The text of a key: `oxi_<purpose>_<code>_<secret><checksum>`.
//!
//! Only letters, digits and `_`, so that a double click selects all of it. The code finds the row
//! and may be shown. The secret has 256 random bits, so a fast digest protects it: there is
//! nothing to guess. The checksum tells a real key from a similar text without asking us, for
//! those who look for leaked keys.

use std::fmt;

use serde::{Serialize, Serializer};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::secret::{SecretString, ct_eq_bytes, random_bytes};

/// Finds keys in texts, in the syntax most scanners understand. [`PresentedKey::parse`] then
/// tells real ones by the checksum.
pub const KEY_PATTERN: &str = r"\boxi_(agent|service|operator)_[0-9a-z]{16}_[0-9A-Za-z]{49}\b";

const DIGEST_CONTEXT: &str = "oxi-auth.access-key.v1";
const CODE_LEN: usize = 16;
/// 43 characters of 62 are 256 bits.
const SECRET_LEN: usize = 43;
/// 6 characters of 62 hold 32 bits.
const CHECKSUM_LEN: usize = 6;
/// Its first 36 characters are the alphabet of the code.
const ALPHABET: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const CODE_ALPHABET_LEN: usize = 36;

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Agent,
    Service,
    /// Operator, only at the local operator door.
    Operator,
}

impl Purpose {
    pub const ALL: [Self; 3] = [Self::Agent, Self::Service, Self::Operator];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Service => "service",
            Self::Operator => "operator",
        }
    }
}

/// The part of a key that names it. Not a secret.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct KeyCode(String);

impl KeyCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The beginning of the key as people see it in a list.
    pub fn shown(&self, purpose: Purpose) -> String {
        format!("oxi_{}_{}", purpose.as_str(), self.0)
    }
}

impl TryFrom<String> for KeyCode {
    type Error = KeyTextError;

    fn try_from(code: String) -> Result<Self, KeyTextError> {
        if code.len() == CODE_LEN && code.bytes().all(|b| CODE_ALPHABET.contains(&b)) {
            Ok(Self(code))
        } else {
            Err(KeyTextError::Malformed)
        }
    }
}

const CODE_ALPHABET: &[u8] = ALPHABET.split_at(CODE_ALPHABET_LEN).0;

/// What is stored of a key instead of the key.
#[derive(Clone, Copy)]
pub struct KeyDigest([u8; 32]);

impl KeyDigest {
    fn of(text: &str) -> Self {
        Self(blake3::derive_key(DIGEST_CONTEXT, text.as_bytes()))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Takes the same time wherever the two differ.
    pub(super) fn is(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.0, &other.0)
    }
}

impl From<[u8; 32]> for KeyDigest {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for KeyDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyDigest([REDACTED])")
    }
}

impl Serialize for KeyDigest {
    /// A digest is only for the storage. In an answer it would be a mistake.
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("a digest of a key is not shown"))
    }
}

/// Why a text is not a key. The sender is not told: they get the answer about a wrong key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyTextError {
    #[error("not a key of this module")]
    NotAKey,
    #[error("a key of this module with a wrong length or a wrong character")]
    Malformed,
    #[error("a key of this module with a wrong checksum: a typing error or an invented key")]
    Checksum,
}

/// A key somebody has just shown. Nothing is known about it yet.
#[derive(Clone)]
pub struct PresentedKey {
    purpose: Purpose,
    code: KeyCode,
    digest: KeyDigest,
}

impl PresentedKey {
    pub fn parse(text: &str) -> Result<Self, KeyTextError> {
        let (purpose, rest) = Purpose::ALL
            .into_iter()
            .find_map(|purpose| {
                let rest = text.strip_prefix("oxi_")?;
                let rest = rest.strip_prefix(purpose.as_str())?;
                Some((purpose, rest.strip_prefix('_')?))
            })
            .ok_or(KeyTextError::NotAKey)?;
        let (code, tail) = rest.split_once('_').ok_or(KeyTextError::Malformed)?;
        let code = KeyCode::try_from(code.to_owned())?;
        if tail.len() != SECRET_LEN + CHECKSUM_LEN || !tail.bytes().all(|b| ALPHABET.contains(&b)) {
            return Err(KeyTextError::Malformed);
        }
        let (body, checksum) = text
            .len()
            .checked_sub(CHECKSUM_LEN)
            .and_then(|at| text.split_at_checked(at))
            .ok_or(KeyTextError::Malformed)?;
        if checksum_of(body) != checksum {
            return Err(KeyTextError::Checksum);
        }
        Ok(Self {
            purpose,
            code,
            digest: KeyDigest::of(text),
        })
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    pub fn code(&self) -> &KeyCode {
        &self.code
    }

    pub(super) fn digest(&self) -> &KeyDigest {
        &self.digest
    }
}

impl fmt::Debug for PresentedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PresentedKey({}_…)", self.code.shown(self.purpose))
    }
}

/// A key that has just been made. Its text is shown once and stored nowhere.
#[derive(Debug, Clone)]
pub struct NewKey {
    pub text: SecretString,
    pub code: KeyCode,
    pub digest: KeyDigest,
}

impl NewKey {
    pub(super) fn generate(purpose: Purpose) -> Self {
        let code = KeyCode(random_text(CODE_LEN, CODE_ALPHABET));
        let mut text = code.shown(purpose);
        text.push('_');
        let secret = Zeroizing::new(random_text(SECRET_LEN, ALPHABET));
        text.push_str(&secret);
        text.push_str(&checksum_of(&text));
        Self {
            digest: KeyDigest::of(&text),
            text: SecretString::new(text),
            code,
        }
    }
}

/// Every character is equally likely: bytes that would favour the first ones are thrown away.
fn random_text(len: usize, alphabet: &[u8]) -> String {
    let fair = 256 - 256 % alphabet.len();
    let mut text = String::with_capacity(len);
    while text.len() < len {
        let mut bytes = random_bytes(len - text.len());
        let fair_ones = bytes.iter().copied().map(usize::from).filter(|b| *b < fair);
        text.extend(fair_ones.map(|b| char::from(alphabet[b % alphabet.len()])));
        bytes.zeroize();
    }
    text
}

/// CRC-32 as in zip and PNG, the highest digit first. Any language has it at hand.
fn checksum_of(body: &str) -> String {
    let mut crc = u32::MAX;
    for byte in body.bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    let mut rest = !crc;
    let mut digits = [b'0'; CHECKSUM_LEN];
    for digit in digits.iter_mut().rev() {
        *digit = ALPHABET[(rest % 62) as usize];
        rest /= 62;
    }
    digits.into_iter().map(char::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_the_ordinary_crc32() {
        // The check value of CRC-32 is cbf43926.
        let mut number = 0u64;
        for digit in checksum_of("123456789").bytes() {
            let value = ALPHABET.iter().position(|known| *known == digit).unwrap();
            number = number * 62 + value as u64;
        }
        assert_eq!(number, 0xcbf4_3926);
    }

    #[test]
    fn every_character_of_the_alphabet_is_equally_likely() {
        let mut counts = [0u32; 62];
        for byte in random_text(620_000, ALPHABET).bytes() {
            counts[ALPHABET.iter().position(|known| *known == byte).unwrap()] += 1;
        }
        // 10 000 each; six standard deviations are 600.
        assert!(
            counts.iter().all(|n| n.abs_diff(10_000) < 600),
            "{counts:?}"
        );
    }
}
