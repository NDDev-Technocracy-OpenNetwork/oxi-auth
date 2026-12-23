//! Email addresses and phone numbers in the one form a person is looked up by.
//!
//! A contact keeps what the person typed (`entered`, edges trimmed) and the unique lookup form
//! (`key`). A new contact can only be built by a check. Changing a rule here means recomputing
//! every stored key, so `tests/contact_examples.tsv` pins the result for each known spelling.
//!
//! # Email
//!
//! - The mailbox name is ASCII only and is lowercased. RFC 5321 allows it to be case-sensitive,
//!   people do not expect that. Dots and `+tag` stay: only the mail host knows what they mean.
//!   Names in other alphabets can be allowed later without touching stored keys; the reverse
//!   would need a recount.
//! - The domain may be in any alphabet. The key holds what DNS sees: `xn--` in ASCII.
//!
//! # Phone
//!
//! The key is E.164. The project's default country only helps to read a number typed without
//! `+`; it never becomes part of the key. Kazakhstan and Russia share `+7` and get equal keys.
//!
//! # Where the look-alike protection ends
//!
//! A Cyrillic letter inside a mailbox name is refused. A domain that only looks like another one
//! (for example Cyrillic letters followed by .example) is a distinct domain with its own key, so nobody signs in as someone else;
//! [`Contact::display`] shows it as `xn--` to keep the reader from being fooled. Look-alikes
//! within ASCII (`l` and `1`) are not detected.

use std::fmt;
use std::str::FromStr;

use email_address::{EmailAddress, Options};
use rlibphonenumber::{
    NumberLengthType, PHONE_NUMBER_UTIL, ParseError, PhoneNumber, PhoneNumberFormat, Region,
    ValidationError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ts_rs::TS;
use utoipa::ToSchema;

/// Longest input worth reading, in bytes. A real address or number is far shorter.
pub const MAX_CONTACT_INPUT_BYTES: usize = 1024;
/// RFC 5321 path limit without the angle brackets.
const MAX_EMAIL_KEY_BYTES: usize = 254;

/// What sort of contact a key belongs to. A newer version may know more kinds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema, TS,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContactKind {
    Email,
    Phone,
}

impl ContactKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
        }
    }
}

/// Why a contact was refused. Never carries the value: contacts are personal data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContactError {
    #[error("contact is empty")]
    Empty,
    #[error("contact is too long")]
    TooLong,
    #[error("contact contains a line break or another control character")]
    ControlCharacter,
    #[error("email address has no @")]
    EmailMissingAt,
    #[error("letters before the @ are not Latin")]
    EmailNameNotLatin,
    #[error("quoted mailbox names are not supported")]
    EmailNameQuoted,
    #[error("the part before the @ is empty, too long or has a character that is not allowed")]
    EmailNameInvalid,
    #[error("the part after the @ is not a valid domain")]
    EmailDomainInvalid,
    #[error("phone number contains letters")]
    PhoneLetters,
    #[error("phone number has an extension")]
    PhoneExtension,
    #[error("phone number contains a character that is not allowed")]
    PhoneCharacter,
    #[error("phone number is too short")]
    PhoneTooShort,
    #[error("phone number is too long")]
    PhoneTooLong,
    #[error("phone number has a digit too many or too few")]
    PhoneWrongLength,
    #[error("phone number has an unknown country code")]
    PhoneCountryCode,
    #[error("phone number does not exist in the numbering plan of its country")]
    PhoneNotAssigned,
    #[error("default country is not a two-letter code of a country with phone numbers")]
    UnknownCountry,
    #[error("stored contact key does not have the shape of a key")]
    StoredKeyMalformed,
    #[error("stored contact key differs from what the current rule gives")]
    StoredKeyOutdated,
}

impl ContactError {
    /// Code of the answer to a client.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Empty => "contact_empty",
            Self::TooLong => "contact_too_long",
            Self::ControlCharacter => "contact_control_character",
            Self::EmailMissingAt => "contact_email_missing_at",
            Self::EmailNameNotLatin => "contact_email_name_not_latin",
            Self::EmailNameQuoted => "contact_email_name_quoted",
            Self::EmailNameInvalid => "contact_email_name_invalid",
            Self::EmailDomainInvalid => "contact_email_domain_invalid",
            Self::PhoneLetters => "contact_phone_letters",
            Self::PhoneExtension => "contact_phone_extension",
            Self::PhoneCharacter => "contact_phone_character",
            Self::PhoneTooShort => "contact_phone_too_short",
            Self::PhoneTooLong => "contact_phone_too_long",
            Self::PhoneWrongLength => "contact_phone_wrong_length",
            Self::PhoneCountryCode => "contact_phone_country_code",
            Self::PhoneNotAssigned => "contact_phone_not_assigned",
            Self::UnknownCountry => "contact_unknown_country",
            Self::StoredKeyMalformed => "contact_stored_key_malformed",
            Self::StoredKeyOutdated => "contact_stored_key_outdated",
        }
    }
}

/// Country in which a phone number without `+` is read. Set by the project, not by the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultCountry(Region);

impl FromStr for DefaultCountry {
    type Err = ContactError;

    /// Reads a two-letter ISO 3166-1 code such as `KZ`.
    fn from_str(code: &str) -> Result<Self, Self::Err> {
        Region::from_code(code)
            .ok()
            .filter(|region| {
                PHONE_NUMBER_UTIL
                    .get_country_code_for_region(*region)
                    .is_some()
            })
            .map(Self)
            .ok_or(ContactError::UnknownCountry)
    }
}

/// What every contact stores. Two contacts are the same when their keys are the same.
#[derive(Clone)]
struct Forms {
    entered: String,
    key: String,
}

impl PartialEq for Forms {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for Forms {}

impl std::hash::Hash for Forms {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key.hash(state);
    }
}

impl fmt::Debug for Forms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// A checked email address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Email(Forms);

impl Email {
    /// Checks an address typed by a person.
    pub fn parse(raw: &str) -> Result<Self, ContactError> {
        let entered = trimmed(raw)?;
        let (name, domain) = entered
            .rsplit_once('@')
            .ok_or(ContactError::EmailMissingAt)?;
        let key = format!("{}@{}", mailbox_name(name)?, ascii_domain(domain)?);
        if key.len() > MAX_EMAIL_KEY_BYTES {
            return Err(ContactError::TooLong);
        }
        let strict = Options::default()
            .without_display_text()
            .without_domain_literal()
            .with_required_tld();
        EmailAddress::parse_with_options(&key, strict)
            .map_err(|_| ContactError::EmailDomainInvalid)?;
        Ok(Self(Forms {
            entered: entered.to_owned(),
            key,
        }))
    }

    /// As typed, without the spaces around it. This is what the person is shown.
    pub fn entered(&self) -> &str {
        &self.0.entered
    }

    /// The form a person is looked up by, also the address to send mail to.
    pub fn key(&self) -> &str {
        &self.0.key
    }

    /// A hint for the screen, such as `i***@***.org`. Not for logs: contacts do not go there in any
    /// form.
    pub fn masked(&self) -> String {
        let key = self.key();
        let first = key.get(..1).unwrap_or_default();
        let top = key.rsplit('.').next().unwrap_or_default();
        format!("{first}***@***.{top}")
    }
}

/// A checked phone number.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Phone(Forms);

impl Phone {
    /// Checks a number typed by a person. `default_country` matters only without `+`.
    pub fn parse(raw: &str, default_country: DefaultCountry) -> Result<Self, ContactError> {
        let entered = trimmed(raw)?;
        Ok(Self(Forms {
            entered: entered.to_owned(),
            key: phone_key(entered, Some(default_country.0))?,
        }))
    }

    /// As typed, without the spaces around it. This is what the person is shown.
    pub fn entered(&self) -> &str {
        &self.0.entered
    }

    /// The form a person is looked up by, also the number to dial: E.164.
    pub fn key(&self) -> &str {
        &self.0.key
    }
}

/// A contact of any kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Contact {
    Email(Email),
    Phone(Phone),
}

impl From<Email> for Contact {
    fn from(email: Email) -> Self {
        Self::Email(email)
    }
}

impl From<Phone> for Contact {
    fn from(phone: Phone) -> Self {
        Self::Phone(phone)
    }
}

impl Contact {
    /// Reads what a person typed into the one field of a sign-in form: an email when it has an `@`,
    /// a phone number otherwise.
    pub fn parse(raw: &str, default_country: DefaultCountry) -> Result<Self, ContactError> {
        if raw.contains('@') {
            Email::parse(raw).map(Self::Email)
        } else {
            Phone::parse(raw, default_country).map(Self::Phone)
        }
    }

    /// Takes a contact back from the database.
    ///
    /// The key was checked when it was written, so only its shape is looked at. A number that a
    /// newer library no longer knows must not lock its owner out. Never pass user input here.
    pub fn from_stored(
        kind: ContactKind,
        entered: String,
        key: String,
    ) -> Result<Self, ContactError> {
        let well_formed = match kind {
            ContactKind::Email => key.split_once('@').is_some_and(|(name, domain)| {
                let part = |part: &str| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
                };
                part(name) && part(domain)
            }),
            ContactKind::Phone => key.strip_prefix('+').is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            }),
        };
        if !well_formed {
            return Err(ContactError::StoredKeyMalformed);
        }
        let forms = Forms { entered, key };
        Ok(match kind {
            ContactKind::Email => Self::Email(Email(forms)),
            ContactKind::Phone => Self::Phone(Phone(forms)),
        })
    }

    /// Compares the key with what the current rule gives. For the database check command, not
    /// for sign-in.
    ///
    /// An email is derived again from what was typed. A phone is derived from its own key: the
    /// typed text needs the default country of that day, which is not stored.
    pub fn check_stored_key(&self) -> Result<(), ContactError> {
        let current = match self {
            Self::Email(email) => Email::parse(email.entered())?.0.key,
            Self::Phone(phone) => phone_key(phone.key(), None)?,
        };
        if current == self.key() {
            Ok(())
        } else {
            Err(ContactError::StoredKeyOutdated)
        }
    }

    pub const fn kind(&self) -> ContactKind {
        match self {
            Self::Email(_) => ContactKind::Email,
            Self::Phone(_) => ContactKind::Phone,
        }
    }

    const fn forms(&self) -> &Forms {
        match self {
            Self::Email(Email(forms)) | Self::Phone(Phone(forms)) => forms,
        }
    }

    /// As typed, without the spaces around it. This is what the person is shown.
    pub fn entered(&self) -> &str {
        &self.forms().entered
    }

    /// The form a person is looked up by.
    pub fn key(&self) -> &str {
        &self.forms().key
    }

    /// The form shown to an administrator: an email with an ASCII domain, a phone with spaces.
    pub fn display(&self) -> String {
        match self {
            Self::Email(email) => email.key().to_owned(),
            Self::Phone(phone) => PhoneNumber::parse(phone.key(), None).map_or_else(
                |_| phone.key().to_owned(),
                |number| {
                    number
                        .format_as(PhoneNumberFormat::International)
                        .into_owned()
                },
            ),
        }
    }

    /// A hint for the screen, such as "the code was sent to `i***@***.org`".
    ///
    /// Not for logs: contacts do not go there in any form.
    pub fn masked(&self) -> String {
        match self {
            Self::Email(email) => email.masked(),
            Self::Phone(phone) => {
                let key = phone.key();
                let last = key.get(key.len().saturating_sub(2)..).unwrap_or_default();
                format!("+***{last}")
            }
        }
    }
}

/// A contact as the API returns it. The lookup key stays inside.
#[derive(Clone, PartialEq, Eq, Serialize, ToSchema, TS)]
pub struct ContactView {
    pub kind: ContactKind,
    pub entered: String,
    pub display: String,
}

impl From<&Contact> for ContactView {
    fn from(contact: &Contact) -> Self {
        Self {
            kind: contact.kind(),
            entered: contact.entered().to_owned(),
            display: contact.display(),
        }
    }
}

impl fmt::Debug for ContactView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactView")
            .field("kind", &self.kind)
            .field("entered", &"[REDACTED]")
            .field("display", &"[REDACTED]")
            .finish()
    }
}

fn trimmed(raw: &str) -> Result<&str, ContactError> {
    if raw.len() > MAX_CONTACT_INPUT_BYTES {
        return Err(ContactError::TooLong);
    }
    if raw.chars().any(is_forbidden_contact_char) {
        return Err(ContactError::ControlCharacter);
    }
    let entered = raw.trim();
    if entered.is_empty() {
        Err(ContactError::Empty)
    } else {
        Ok(entered)
    }
}

/// Control characters (NUL, CR, LF, TAB, DEL, NEL `U+0085`, etc.) and Unicode line/paragraph
/// separators (`U+2028`, `U+2029`), checked before trimming so edges cannot hide them.
const fn is_forbidden_contact_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

fn mailbox_name(raw: &str) -> Result<String, ContactError> {
    if raw.chars().any(|c| !c.is_ascii() && c.is_alphabetic()) {
        return Err(ContactError::EmailNameNotLatin);
    }
    // `"ivan"@` and `ivan@` are one mailbox, two keys for it would be two people.
    if raw.starts_with('"') {
        return Err(ContactError::EmailNameQuoted);
    }
    if !raw.is_ascii() || !EmailAddress::is_valid_local_part(raw) {
        return Err(ContactError::EmailNameInvalid);
    }
    Ok(raw.to_ascii_lowercase())
}

fn ascii_domain(raw: &str) -> Result<String, ContactError> {
    let domain = idna::domain_to_ascii_strict(raw).map_err(|_| ContactError::EmailDomainInvalid)?;
    // An all-digit last label means an IP address (RFC 3696, section 2).
    let is_address = domain
        .rsplit('.')
        .next()
        .is_some_and(|top| top.bytes().all(|b| b.is_ascii_digit()));
    if is_address {
        return Err(ContactError::EmailDomainInvalid);
    }
    Ok(domain)
}

fn phone_key(entered: &str, default_country: Option<Region>) -> Result<String, ContactError> {
    let digits = dialled_digits(entered)?;
    read_number(&digits, default_country).or_else(|refusal| {
        // `7916...` typed without `+` in a project set to Kazakhstan. The library drops the
        // country code only when the rest is a Kazakh number, but `+7` is shared with Russia.
        let has_country_code = default_country
            .and_then(|region| PHONE_NUMBER_UTIL.get_country_code_for_region(region))
            .is_some_and(|code| digits.starts_with(&code.to_string()));
        if has_country_code {
            read_number(&format!("+{digits}"), None).map_err(|_| refusal)
        } else {
            Err(refusal)
        }
    })
}

fn read_number(digits: &str, default_country: Option<Region>) -> Result<String, ContactError> {
    let number = PhoneNumber::parse(digits, default_country).map_err(|error| match error {
        ParseError::InvalidCountryCode => ContactError::PhoneCountryCode,
        ParseError::TooLongNsn => ContactError::PhoneTooLong,
        ParseError::NotANumber(_) | ParseError::TooShortNsn | ParseError::TooShortAfterIdd => {
            ContactError::PhoneTooShort
        }
    })?;
    match number.is_possible_with_reason() {
        Ok(NumberLengthType::IsPossible) if number.is_valid() => {
            Ok(number.format_as(PhoneNumberFormat::E164).into_owned())
        }
        Ok(NumberLengthType::IsPossible) => Err(ContactError::PhoneNotAssigned),
        Ok(NumberLengthType::IsPossibleLocalOnly) | Err(ValidationError::TooShort) => {
            Err(ContactError::PhoneTooShort)
        }
        Err(ValidationError::TooLong) => Err(ContactError::PhoneTooLong),
        Err(ValidationError::InvalidLength) => Err(ContactError::PhoneWrongLength),
        Err(ValidationError::InvalidCountryCode) => Err(ContactError::PhoneCountryCode),
    }
}

/// Leaves an optional leading `+` and ASCII digits, so the workspace has nothing to guess: on its
/// own it reads letters as keypad digits and drops whatever follows the number.
fn dialled_digits(entered: &str) -> Result<String, ContactError> {
    let number = match entered.split_at_checked(4) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("tel:") => rest,
        _ => entered,
    };
    let mut dialled = String::with_capacity(number.len());
    for c in number.chars() {
        match c {
            '0'..='9' => dialled.push(c),
            '\u{ff10}'..='\u{ff19}' => {
                dialled.extend(char::from_digit(u32::from(c) - 0xff10, 10));
            }
            '+' | '\u{ff0b}' if dialled.is_empty() => dialled.push('+'),
            '#' | '*' | ',' | ';' => return Err(ContactError::PhoneExtension),
            _ if is_phone_separator(c) => {}
            _ if c.is_alphabetic() => return Err(ContactError::PhoneLetters),
            _ => return Err(ContactError::PhoneCharacter),
        }
    }
    Ok(dialled)
}

/// Spaces, dashes, brackets and dots people write, and the safe invisible marks a clipboard adds.
///
/// Bidi overrides (`U+202D`/`U+202E`), RLE (`U+202B`), and isolates (`U+2066..=U+2069`) are
/// deliberately excluded so Trojan-Source spoofing characters are rejected.
fn is_phone_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(c,
            '-' | '(' | ')' | '.' | '~'
            | '\u{ad}' | '\u{2060}' | '\u{feff}'       // soft hyphen, word joiner, BOM
            | '\u{200b}'..='\u{200d}'                  // zero-width characters
            | '\u{202a}' | '\u{202c}'                  // clipboard LRE / PDF wrapper
            | '\u{2010}'..='\u{2015}' | '\u{2212}'     // dashes and minus
            | '\u{ff08}' | '\u{ff09}' | '\u{ff0d}' | '\u{ff0e}' // full-width ( ) - .
        )
}
