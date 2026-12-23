//! A reason or a name that a program chose, never a text somebody typed.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_CODE_CHARS: usize = 64;

/// Short name such as `unpaid_loans`, `privacy_policy`, or `checkbox_web`. It goes to journals,
/// events, and screens and stays there after a person is erased, so it cannot hold a name, a
/// sentence, an address, or a phone number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Code(Cow<'static, str>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a code starts with a letter and has up to {MAX_CODE_CHARS} of `a-z`, `0-9`, `_`, `-`")]
pub struct NotACode;

impl Code {
    pub fn new(text: impl Into<String>) -> Result<Self, NotACode> {
        let text = text.into();
        if is_code(&text) {
            Ok(Self(Cow::Owned(text)))
        } else {
            Err(NotACode)
        }
    }

    /// A code written in a program. In a `const` a wrong one does not build:
    ///
    /// ```
    /// use oxi_auth_core::erasure::Code;
    /// const BUSY: Code = Code::fixed("journal_busy");
    /// assert_eq!(BUSY.as_str(), "journal_busy");
    /// ```
    ///
    /// ```compile_fail,E0080
    /// use oxi_auth_core::erasure::Code;
    /// const BUSY: Code = Code::fixed("the journal is busy");
    /// assert_eq!(BUSY.as_str(), "journal_busy");
    /// ```
    pub const fn fixed(text: &'static str) -> Self {
        assert!(is_code(text), "not a code, see `NotACode`");
        Self(Cow::Borrowed(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const fn is_code(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CODE_CHARS || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut at = 1;
    while at < bytes.len() {
        if !matches!(bytes[at], b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-') {
            return false;
        }
        at += 1;
    }
    true
}

impl TryFrom<String> for Code {
    type Error = NotACode;

    fn try_from(text: String) -> Result<Self, NotACode> {
        Self::new(text)
    }
}

impl From<Code> for String {
    fn from(code: Code) -> Self {
        code.0.into_owned()
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
