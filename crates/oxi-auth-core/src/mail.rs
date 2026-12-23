//! Letters to people: what is sent, to whom, on whose behalf, and how delivery can fail.
//!
//! The texts belong to the project. This module only fixes what a letter of each kind may say.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use url::Url;
use uuid::Uuid;

use crate::error::{AuthError, AuthResult};
use crate::factors::EmailOtpPurpose;
use crate::letters::SecurityEvent;
use crate::secret::SecretString;

/// Sends one letter. The recipient has already been verified or is being verified by this letter.
///
/// The sender is never an argument: it follows from the place, so a caller cannot forge it.
#[dynosaur::dynosaur(pub DynMailSender = dyn(box) MailSender)]
pub trait MailSender: Send + Sync {
    fn send(&self, mail: &Mail) -> impl Future<Output = Result<(), MailError>> + Send;
}

/// One letter to one person.
#[derive(Debug, Clone)]
pub struct Mail {
    /// Identifies the letter. A retry keeps it, so the receiving side can drop a duplicate.
    pub id: Uuid,
    pub place: MailPlace,
    /// Language of the person, if known.
    pub language: Option<Language>,
    pub kind: MailKind,
    pub recipient: MailRecipient,
    pub data: MailData,
}

/// Path from the root of the place tree to the place that writes to the person.
///
/// Settings are looked up from the deepest place to the root, then in the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailPlace {
    root: Uuid,
    below: Vec<Uuid>,
}

impl MailPlace {
    pub fn root(root: Uuid) -> Self {
        Self {
            root,
            below: Vec::new(),
        }
    }

    /// Go one level down the tree.
    #[must_use]
    pub fn child(mut self, place: Uuid) -> Self {
        self.below.push(place);
        self
    }

    pub fn deepest_first(&self) -> impl Iterator<Item = &Uuid> {
        self.below.iter().rev().chain(std::iter::once(&self.root))
    }
}

/// Language tag such as `kk`, `ru` or `kk-KZ`, kept in lower case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Language(String);

impl Language {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The language without region and script: `kk` for `kk-kz`.
    pub fn primary(&self) -> Self {
        let primary = self.0.split('-').next().unwrap_or_default();
        Self(primary.to_owned())
    }
}

impl FromStr for Language {
    type Err = AuthError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut subtags = raw.split('-');
        let primary_ok = subtags.next().is_some_and(|tag| {
            (2..=3).contains(&tag.len()) && tag.bytes().all(|b| b.is_ascii_alphabetic())
        });
        let rest_ok = subtags.all(|tag| {
            (1..=8).contains(&tag.len()) && tag.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        if primary_ok && rest_ok && raw.len() <= 35 {
            Ok(Self(raw.to_ascii_lowercase()))
        } else {
            Err(AuthError::InvalidConfig("invalid language tag".to_owned()))
        }
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Kind of a letter. A project adds its own with [`MailKind::project`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailKind(Cow<'static, str>);

impl MailKind {
    pub const SIGN_IN_CODE: Self = Self(Cow::Borrowed("sign_in_code"));
    pub const SECOND_FACTOR_CODE: Self = Self(Cow::Borrowed("second_factor_code"));
    pub const DEVICE_CODE: Self = Self(Cow::Borrowed("device_code"));
    pub const ADDRESS_CODE: Self = Self(Cow::Borrowed("address_code"));
    pub const MERGE_CODE: Self = Self(Cow::Borrowed("merge_code"));
    pub const PASSWORD_RESET: Self = Self(Cow::Borrowed("password_reset"));
    pub const INVITATION: Self = Self(Cow::Borrowed("invitation"));
    pub const SECURITY_ALERT: Self = Self(Cow::Borrowed("security_alert"));

    /// Kind defined by the project: lower case latin letters, digits and `_`.
    pub fn project(name: impl Into<String>) -> AuthResult<Self> {
        let name = name.into();
        if is_identifier(&name) {
            Ok(Self(Cow::Owned(name)))
        } else {
            Err(AuthError::InvalidConfig(
                "mail kind must be 1 to 64 characters of a-z, 0-9 and _".to_owned(),
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MailKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<EmailOtpPurpose> for MailKind {
    fn from(purpose: EmailOtpPurpose) -> Self {
        match purpose {
            EmailOtpPurpose::AddressValidation => Self::ADDRESS_CODE,
            EmailOtpPurpose::AccountRecovery => Self::PASSWORD_RESET,
            EmailOtpPurpose::SignIn => Self::SIGN_IN_CODE,
            EmailOtpPurpose::SecondStep => Self::SECOND_FACTOR_CODE,
            EmailOtpPurpose::DeviceConfirmation => Self::DEVICE_CODE,
        }
    }
}

fn is_identifier(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// What the templates of one kind may and must use.
#[derive(Debug, Clone)]
pub struct MailKindSpec {
    pub kind: MailKind,
    pub variables: Vec<MailVariable>,
}

impl MailKindSpec {
    /// Kinds the module sends itself.
    pub fn built_in() -> Vec<Self> {
        let person = || MailVariable::text("person_name").optional();
        let code = |kind| Self {
            kind,
            variables: vec![
                MailVariable::text("code").secret(),
                MailVariable::number("minutes"),
                person(),
            ],
        };
        vec![
            code(MailKind::SIGN_IN_CODE),
            code(MailKind::SECOND_FACTOR_CODE),
            code(MailKind::DEVICE_CODE),
            code(MailKind::ADDRESS_CODE),
            code(MailKind::MERGE_CODE),
            code(MailKind::PASSWORD_RESET),
            Self {
                kind: MailKind::INVITATION,
                variables: vec![
                    MailVariable::url("link").secret(),
                    MailVariable::number("days"),
                    MailVariable::text("inviter_name").optional(),
                    person(),
                ],
            },
            Self {
                kind: MailKind::SECURITY_ALERT,
                variables: vec![
                    MailVariable::choice("event", SecurityEvent::ALL_CODES),
                    MailVariable::text("time"),
                    MailVariable::text("detail").optional(),
                    MailVariable::text("until").optional(),
                    MailVariable::text("device").optional(),
                    MailVariable::text("site").optional(),
                    person(),
                ],
            },
        ]
    }
}

/// One value a template receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailVariable {
    pub name: String,
    pub value: MailVariableType,
    /// The letter is sent without it as well, so a template prints it only after a check.
    pub optional: bool,
    /// The reason the letter exists, such as a code or a link: the body must show it, and the
    /// subject must not, because a phone shows the subject on a locked screen.
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailVariableType {
    Text,
    Number,
    /// An absolute `http` or `https` link without embedded credentials or control characters.
    Url,
    /// One of the listed words. The template turns it into a phrase.
    Choice(Vec<String>),
}

impl MailVariable {
    pub fn text(name: impl Into<String>) -> Self {
        Self::new(name, MailVariableType::Text)
    }

    pub fn number(name: impl Into<String>) -> Self {
        Self::new(name, MailVariableType::Number)
    }

    pub fn url(name: impl Into<String>) -> Self {
        Self::new(name, MailVariableType::Url)
    }

    pub fn choice(name: impl Into<String>, words: &[&str]) -> Self {
        let words = words.iter().map(|word| (*word).to_owned()).collect();
        Self::new(name, MailVariableType::Choice(words))
    }

    fn new(name: impl Into<String>, value: MailVariableType) -> Self {
        Self {
            name: name.into(),
            value,
            optional: false,
            secret: false,
        }
    }

    #[must_use]
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    #[must_use]
    pub fn secret(mut self) -> Self {
        self.secret = true;
        self
    }

    /// Whether the value may be put into a letter under this name.
    pub fn accepts(&self, value: &MailValue) -> bool {
        match (&self.value, value) {
            (MailVariableType::Text, MailValue::Text(_))
            | (MailVariableType::Number, MailValue::Number(_)) => true,
            (MailVariableType::Url, MailValue::Text(text)) => {
                is_safe_mail_url(text.expose_secret())
            }
            (MailVariableType::Choice(words), MailValue::Text(text)) => {
                words.iter().any(|word| word == text.expose_secret())
            }
            _ => false,
        }
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_safe_mail_url(raw: &str) -> bool {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_bidi_control(c))
    {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    matches!(parsed.scheme(), "https" | "http")
        && parsed.host().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

/// Values of one letter by variable name. `Debug` shows the names only.
#[derive(Clone, Default)]
pub struct MailData(BTreeMap<String, MailValue>);

/// A number stays a number so that a template can choose the plural form.
#[derive(Debug, Clone)]
pub enum MailValue {
    Text(SecretString),
    Number(i64),
}

impl MailData {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn text(mut self, name: impl Into<String>, value: impl Into<SecretString>) -> Self {
        self.0.insert(name.into(), MailValue::Text(value.into()));
        self
    }

    #[must_use]
    pub fn number(mut self, name: impl Into<String>, value: i64) -> Self {
        self.0.insert(name.into(), MailValue::Number(value));
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &MailValue)> {
        self.0.iter().map(|(name, value)| (name.as_str(), value))
    }

    pub fn get(&self, name: &str) -> Option<&MailValue> {
        self.0.get(name)
    }
}

impl fmt::Debug for MailData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

/// Address of the person. `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct MailRecipient(String);

impl MailRecipient {
    /// The only way in: the caller has validated the address and put it into its normal form.
    pub fn from_verified(address: impl Into<String>) -> Self {
        Self(address.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MailRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Why a letter was not sent. Carries no text from outside: a mail server often repeats the
/// address in its answer, and the error goes to logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailError {
    /// The letter is fine. Sending it again later may succeed.
    Later {
        reason: MailDelay,
        /// SMTP or HTTP status, if the server gave one.
        status: Option<u16>,
    },
    /// This letter will never be delivered.
    Never {
        reason: MailRefusal,
        status: Option<u16>,
    },
}

impl MailError {
    pub fn later(reason: MailDelay) -> Self {
        Self::Later {
            reason,
            status: None,
        }
    }

    pub fn never(reason: MailRefusal) -> Self {
        Self::Never {
            reason,
            status: None,
        }
    }
}

/// The caller cannot fix delivery, and the details are not for the person who asked for a code.
impl From<MailError> for AuthError {
    fn from(err: MailError) -> Self {
        Self::StoreUnavailable(err.to_string())
    }
}

impl fmt::Display for MailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = match self {
            Self::Later { reason, status } => {
                write!(f, "mail is delayed: {}", reason.as_str())?;
                status
            }
            Self::Never { reason, status } => {
                write!(f, "mail is undeliverable: {}", reason.as_str())?;
                status
            }
        };
        match status {
            Some(status) => write!(f, " (status {status})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for MailError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailDelay {
    /// No connection, or it broke.
    Unreachable,
    /// The whole attempt did not fit into its time limit. The letter may have been accepted.
    Timeout,
    /// The server asks to come back later.
    Deferred,
    /// Settings are broken: no encryption, an unknown certificate, or a certificate of another host.
    Encryption,
    /// Settings are broken: the server does not accept our name and password or key.
    Credentials,
    /// Settings are broken: the server does not let us write from this address.
    Sender,
}

impl MailDelay {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Timeout => "timeout",
            Self::Deferred => "deferred",
            Self::Encryption => "encryption",
            Self::Credentials => "credentials",
            Self::Sender => "sender",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailRefusal {
    /// The address is invalid or the server does not know it.
    Recipient,
    /// The server does not accept the letter itself.
    Content,
    /// No template of this kind, or it failed on this data.
    Template,
    /// The data does not match the kind of the letter.
    Data,
    /// A line break or another control character in the subject.
    Subject,
    /// Neither the places nor the project have a sender.
    NoSender,
    /// Another letter with the same id has already been accepted.
    Duplicate,
}

impl MailRefusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recipient => "recipient",
            Self::Content => "content",
            Self::Template => "template",
            Self::Data => "data",
            Self::Subject => "subject",
            Self::NoSender => "no_sender",
            Self::Duplicate => "duplicate",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_tags_are_normalized_and_checked() {
        let tag: Language = "kk-KZ".parse().unwrap();
        assert_eq!(tag.as_str(), "kk-kz");
        assert_eq!(tag.primary().as_str(), "kk");
        for bad in [
            "",
            "k",
            "kkkk",
            "kk_KZ",
            "kk-",
            "../kk",
            "kk\n",
            crate::test_text::get("language_tag"),
            "ru-",
            "1a",
        ] {
            assert!(bad.parse::<Language>().is_err(), "{bad:?}");
        }
        assert!(serde_json::from_str::<Language>("\"../../etc\"").is_err());
    }

    #[test]
    fn places_are_searched_from_the_deepest() {
        let [org, branch, room] = [1, 2, 3].map(Uuid::from_u128);
        let place = MailPlace::root(org).child(branch).child(room);
        assert_eq!(
            place.deepest_first().copied().collect::<Vec<_>>(),
            [room, branch, org]
        );
    }

    #[test]
    fn project_kinds_cannot_leave_their_directory() {
        assert!(MailKind::project("loan_overdue").is_ok());
        for bad in ["", "../x", "Loan", "a/b", "a b", &"a".repeat(65)] {
            assert!(MailKind::project(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn debug_and_errors_show_no_personal_data() {
        let mail = Mail {
            id: Uuid::nil(),
            place: MailPlace::root(Uuid::nil()),
            language: None,
            kind: MailKind::SIGN_IN_CODE,
            recipient: MailRecipient::from_verified("aigul@example.org"),
            data: MailData::new()
                .text("code", "12345678")
                .number("minutes", 777),
        };
        let shown = format!("{mail:?}");
        for hidden in ["aigul", "12345678", "777"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
        let err = MailError::Never {
            reason: MailRefusal::Recipient,
            status: Some(550),
        };
        assert_eq!(
            err.to_string(),
            "mail is undeliverable: recipient (status 550)"
        );
    }

    #[test]
    fn choice_accepts_listed_words_only() {
        let event = MailVariable::choice("event", &["new_device"]);
        assert!(event.accepts(&MailValue::Text("new_device".into())));
        assert!(!event.accepts(&MailValue::Text("other".into())));
        assert!(!event.accepts(&MailValue::Number(1)));
    }

    #[test]
    fn url_variable_rejects_dangerous_schemes_credentials_and_bidi() {
        let link = MailVariable::url("link");
        assert!(link.accepts(&MailValue::Text("https://app.example.org/join?t=1".into())));
        assert!(link.accepts(&MailValue::Text("http://127.0.0.1:8080/join".into())));
        for bad in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            " https://app.example.org/join",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "https://user:pass@app.example.org/join",
            "https://app.example.org/join\r\nX: 1",
            "https://app.example.org/join\u{202E}evil",
            "//evil.example/join",
            "",
        ] {
            assert!(!link.accepts(&MailValue::Text(bad.into())), "{bad:?}");
        }
        assert!(!link.accepts(&MailValue::Number(42)));
    }
}
