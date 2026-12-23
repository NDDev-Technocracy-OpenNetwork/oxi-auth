//! Port for names the project itself gives to people, such as the number of a member card.

use std::fmt;
use std::future::Future;

use uuid::Uuid;

use crate::error::{AuthError, AuthResult};
use crate::text::is_forbidden_text_char;

/// Longest name worth looking up, in characters.
pub const MAX_NAME_CHARS: usize = 128;

/// Maximum raw UTF-8 byte length accepted before trimming, matching [`crate::text`] so oversized
/// whitespace-padded inputs cannot burn CPU or memory.
pub const MAX_RAW_NAME_BYTES: usize = MAX_NAME_CHARS * 4 + 64;

/// Finds the person behind a name the project has given them.
///
/// **A name proves nothing.** It is printed on a card, and whoever has seen the card knows it. The
/// module only learns whom to send a code to, and the code proves who has come. A project whose way
/// really proves something needs another port.
///
/// - Say `None` for a name nobody has, and an error only when you could not look.
/// - The answer is a person of the module and not a row of the project. The module itself checks that
///   they are a member here and may sign in.
/// - The module gives up after a few seconds, asks only a few times at once, and does not tell
///   whoever typed the name what came out, unless the project wants it.
#[dynosaur::dynosaur(pub DynPersonFinder = dyn(box) PersonFinder)]
pub trait PersonFinder: Send + Sync {
    fn find(
        &self,
        tenant_id: Uuid,
        name: &TypedName,
    ) -> impl Future<Output = AuthResult<Option<Uuid>>> + Send;
}

/// What somebody typed, without spaces around it. How a name is written is up to the project:
/// An uppercase card prefix with a hyphen and its lowercase form with a space may identify the same card.
///
/// It may lead to a person, so `Debug` hides it. Do not write it to a journal.
#[derive(Clone, PartialEq, Eq)]
pub struct TypedName(String);

impl TypedName {
    pub fn parse(typed: &str) -> AuthResult<Self> {
        if typed.len() > MAX_RAW_NAME_BYTES || typed.chars().any(is_forbidden_text_char) {
            return Err(AuthError::InvalidName);
        }
        let name = typed.trim();
        let count = name.chars().take(MAX_NAME_CHARS + 1).count();
        if count == 0 || count > MAX_NAME_CHARS {
            return Err(AuthError::InvalidName);
        }
        Ok(Self(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TypedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedName([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_trimmed_and_otherwise_left_alone() {
        let name = TypedName::parse(crate::test_text::get("padded_card")).unwrap();
        assert_eq!(name.as_str(), crate::test_text::get("card_upper"));
        assert_eq!(format!("{name:?}"), "TypedName([REDACTED])");
        assert!(
            TypedName::parse(&crate::test_text::get("card_letter").repeat(MAX_NAME_CHARS)).is_ok()
        );
        let padded_at_cap = format!("{}A", " ".repeat(MAX_RAW_NAME_BYTES - 1));
        assert_eq!(TypedName::parse(&padded_at_cap).unwrap().as_str(), "A");
        // Zero-width joiners remain allowed (consistent with `crate::text`).
        assert!(TypedName::parse(crate::test_text::get("name_with_joiner")).is_ok());
    }

    #[test]
    fn what_cannot_be_a_name_is_refused() {
        let long = "1".repeat(MAX_NAME_CHARS + 1);
        let raw_oversized = format!("{}A", " ".repeat(MAX_RAW_NAME_BYTES));
        for typed in [
            "",
            "   ",
            " \t ",
            crate::test_text::get("name_with_newline"),
            crate::test_text::get("name_with_return"),
            "12\n34",
            "12\t34",
            "12\u{0}34",
            "12\u{0085}34",
            "12\u{2028}34",
            "12\u{2029}34",
            "12\u{202E}34",
            "12\u{202A}34",
            "12\u{2066}34",
            "\u{200F}1234",
            "\u{061C}1234",
            &long,
            &raw_oversized,
        ] {
            let refused = TypedName::parse(typed);
            assert!(matches!(refused, Err(AuthError::InvalidName)), "{typed:?}");
        }
    }
}
