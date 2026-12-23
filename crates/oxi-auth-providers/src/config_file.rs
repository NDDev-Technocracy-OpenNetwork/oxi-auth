//! Reading JSON that holds secrets or people, such as the key file of the server. Therefore an error names the place of a
//! mistake and never repeats what is written there.

use std::fmt;
use std::path::Path;

use oxi_auth_core::secret::SecretString;
use serde::de::DeserializeOwned;
use serde_json::error::Category;
use serde_path_to_error::{Path as FieldPath, Segment};

/// What is wrong with a file. The journal names it by a constant event name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    Unreadable,
    Syntax,
    UnknownField,
    MissingField,
    WrongValue,
    /// The file is fine, but the key in it was retired or revoked, or it differs from the known one.
    KeyRefused,
    StoreUnreadable,
}

#[derive(Debug)]
pub struct ConfigError {
    pub problem: Problem,
    pub text: String,
}

impl ConfigError {
    /// For `map_err`.
    pub fn because(problem: Problem) -> impl FnOnce(String) -> Self {
        move |text| Self { problem, text }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for String {
    fn from(error: ConfigError) -> Self {
        error.text
    }
}

/// Read `path`. `T` refuses unknown fields, see [`Problem::UnknownField`].
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T, ConfigError> {
    let file = path.display();
    let raw = std::fs::read_to_string(path)
        .map(SecretString::new)
        .map_err(|e| format!("failed reading {file}: {e}"))
        .map_err(ConfigError::because(Problem::Unreadable))?;
    parse(raw.expose_secret()).map_err(|(problem, place)| ConfigError {
        problem,
        text: format!("invalid {file}: {place}"),
    })
}

/// Read JSON that is no file. The second part of an error names the place.
///
/// `T` refuses unknown fields. Every name on the way to an error is therefore
/// one of ours, except the last one of an unknown field.
pub fn parse<T: DeserializeOwned>(json: &str) -> Result<T, (Problem, String)> {
    let mut input = serde_json::Deserializer::from_str(json);
    let parsed = serde_path_to_error::deserialize(&mut input).map_err(|e| {
        let error = e.inner();
        let place = format!("line {} column {}", error.line(), error.column());
        // `serde_json` builds the text of a data error from the value, except for these three.
        let text = error.to_string();
        let named = |kind: &str| text.starts_with(&format!("{kind} field `"));
        match error.classify() {
            Category::Io | Category::Syntax | Category::Eof => {
                (Problem::Syntax, format!("{text}{}", inside(e.path(), 0)))
            }
            Category::Data if named("duplicate") => {
                (Problem::Syntax, format!("{text}{}", inside(e.path(), 0)))
            }
            Category::Data if named("missing") => (
                Problem::MissingField,
                format!("{text}{}", inside(e.path(), 0)),
            ),
            Category::Data if named("unknown") => (
                Problem::UnknownField,
                format!(
                    "unknown field at {place}{}; this version does not know it, remove it",
                    inside(e.path(), 1)
                ),
            ),
            Category::Data => (
                Problem::WrongValue,
                format!("wrong value at {place}{}", inside(e.path(), 0)),
            ),
        }
    })?;
    input.end().map_err(|e| (Problem::Syntax, e.to_string()))?;
    Ok(parsed)
}

/// Where in the file, leaving out the last `skipped` steps.
fn inside(path: &FieldPath, skipped: usize) -> String {
    let steps: Vec<&Segment> = path.iter().collect();
    let mut name = String::new();
    for step in steps.iter().take(steps.len().saturating_sub(skipped)) {
        match step {
            Segment::Map { key } if name.is_empty() => name.push_str(key),
            // The operator chooses these names.
            Segment::Map { .. } if name == "mail.servers" => name.push_str(".<name>"),
            Segment::Map { key } => {
                name.push('.');
                name.push_str(key);
            }
            Segment::Seq { index } => name.push_str(&format!("[{index}]")),
            Segment::Enum { .. } | Segment::Unknown => {}
        }
    }
    if name.is_empty() {
        name
    } else {
        format!(", in {name}")
    }
}
