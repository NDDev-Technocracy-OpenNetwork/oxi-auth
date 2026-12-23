//! A person's name as the browser reported it.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

const MAX_NAME_CHARS: usize = 100;

/// Name to prefill in a profile form, not a fact about the person.
///
/// Apple sends it once, on the first sign-in, next to the signed answer and not inside it, so the
/// person or anyone in the browser can change it. It never takes part in finding an account or in
/// deciding rights, and the application shows it for confirmation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SuggestedName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
}

impl std::fmt::Debug for SuggestedName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SuggestedName([REDACTED])")
    }
}

impl SuggestedName {
    /// Read the `user` field of Apple's form. Everything except the two name parts is ignored,
    /// the email included: the trusted one is inside the ID token.
    pub fn from_apple_user_field(raw: &str) -> Option<Self> {
        #[derive(Deserialize)]
        struct User {
            name: Name,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Name {
            #[serde(default)]
            first_name: Option<String>,
            #[serde(default)]
            last_name: Option<String>,
        }

        let name = serde_json::from_str::<User>(raw).ok()?.name;
        let suggested = Self {
            given_name: name.first_name.as_deref().and_then(clean),
            family_name: name.last_name.as_deref().and_then(clean),
        };
        (suggested.given_name.is_some() || suggested.family_name.is_some()).then_some(suggested)
    }

    /// One line for screens, until the person writes the name themselves.
    pub fn display_name(&self) -> String {
        let parts = [self.given_name.as_deref(), self.family_name.as_deref()];
        parts.into_iter().flatten().collect::<Vec<_>>().join(" ")
    }
}

/// Drop characters that are invisible or change the direction of the text around them. The joiners
/// U+200C and U+200D stay: Persian and Indic names need them.
fn clean(raw: &str) -> Option<String> {
    let name: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061C}'
                        | '\u{200B}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .skip_while(|c| c.is_whitespace())
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim_end();
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: serde_json::Value) -> Option<SuggestedName> {
        SuggestedName::from_apple_user_field(&value.to_string())
    }

    #[test]
    fn both_name_parts_are_read_and_the_email_is_not() {
        let name = read(serde_json::json!({
            "name": { "firstName": crate::test_text::get("padded_given_name"), "lastName": crate::test_text::get("compound_family_name") },
            "email": "victim@example.com"
        }))
        .unwrap();
        assert_eq!(
            name.given_name.as_deref(),
            Some(crate::test_text::get("short_name"))
        );
        assert_eq!(
            name.family_name.as_deref(),
            Some(crate::test_text::get("compound_family_name"))
        );
        assert!(
            !serde_json::to_string(&name)
                .unwrap()
                .contains("victim@example.com")
        );
        assert!(!format!("{name:?}").contains(crate::test_text::get("short_name")));
    }

    #[test]
    fn invisible_and_direction_characters_are_removed_and_length_is_capped() {
        let name = read(serde_json::json!({
            "name": { "firstName": "Tag\u{202E}\u{0000}\r\n\u{2066}\u{FEFF}", "lastName": crate::test_text::get("wide_character").repeat(5000) }
        }))
        .unwrap();
        assert_eq!(name.given_name.as_deref(), Some("Tag"));
        assert_eq!(name.family_name.unwrap().chars().count(), MAX_NAME_CHARS);
    }

    #[test]
    fn a_damaged_or_empty_field_gives_no_name() {
        assert!(SuggestedName::from_apple_user_field("not json").is_none());
        assert!(read(serde_json::json!({ "email": "a@example.com" })).is_none());
        assert!(read(serde_json::json!({ "name": { "firstName": 7 } })).is_none());
        assert!(
            read(serde_json::json!({ "name": { "firstName": " \u{200B} ", "lastName": "" } }))
                .is_none()
        );
    }
}
