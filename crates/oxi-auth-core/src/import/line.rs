//! One line of JSON per person, the input of the server command.
//!
//! A line is the full state of a person. A field that is missing or unknown refuses the line: a
//! forgotten list of contacts must not take the addresses away. `v` names the set of fields, so a
//! later version can ask for more of them.

use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use super::{
    ImportAdapter, ImportedConsent, ImportedContact, ImportedMembership, ImportedName,
    ImportedPassword, ImportedPerson, ImportedRole, ImportedState, Note, Standing,
};
use crate::code::Code;
use crate::consent::{DocumentKey, Language, VersionLabel};
use crate::contact::{Contact, ContactKind, DefaultCountry, Email, Phone};
use crate::secret::SecretString;

/// The only set of fields there is.
const VERSION: u32 = 1;

/// A line as it is written. Fields a merged or an erased person does not have are optional here
/// and checked by [`ImportLine::into_person`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportLine {
    v: u32,
    id: Uuid,
    state: ImportedState,
    #[serde(default, deserialize_with = "given")]
    name: Option<Option<String>>,
    #[serde(default, deserialize_with = "given")]
    locale: Option<Option<String>>,
    #[serde(default, deserialize_with = "given")]
    created_at: Option<Option<DateTime<Utc>>>,
    #[serde(default, deserialize_with = "given")]
    contacts: Option<Option<Vec<ContactLine>>>,
    #[serde(default, deserialize_with = "given")]
    password_hash: Option<Option<SecretString>>,
    /// Not every system counts its passwords.
    #[serde(default, deserialize_with = "given")]
    password_version: Option<Option<u64>>,
    #[serde(default, deserialize_with = "given")]
    memberships: Option<Option<Vec<MembershipLine>>>,
    #[serde(default, deserialize_with = "given")]
    consents: Option<Option<Vec<ConsentLine>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactLine {
    kind: ContactKind,
    value: String,
    #[serde(deserialize_with = "nullable")]
    proved_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "use")]
    used_for: ContactUse,
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ContactUse {
    #[default]
    SignIn,
    Former,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipLine {
    organization: Uuid,
    state: MembershipState,
    requires_second_factor: bool,
    roles: Vec<RoleLine>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum MembershipState {
    Active,
    Suspended,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleLine {
    role: String,
    place: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentLine {
    document: Code,
    /// Without one it is a document of the whole project.
    organization: Option<Uuid>,
    version: VersionLabel,
    language: Language,
    method: Code,
    accepted_at: DateTime<Utc>,
    withdrawn_at: Option<DateTime<Utc>>,
}

/// Why a line that is good JSON is no person. Names a field and never what is written there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "refused", rename_all = "snake_case")]
pub enum LineRefusal {
    /// The line was written for another version of this command.
    UnknownVersion,
    MissingField {
        field: &'static str,
    },
    /// A merged or an erased person has nothing but the number.
    ExtraField {
        field: &'static str,
    },
    /// The database cannot store this text, for example a zero byte.
    WrongText {
        field: &'static str,
    },
    /// An address of a merged record was never proved. Leave it out.
    FormerNotProved,
    /// The return date of a leaving person is before the request date.
    ReturnBeforeRequest,
}

/// Keeps `null` apart from a missing field.
fn given<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// `null` is allowed, a missing field is not.
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn required<T>(value: Option<T>, field: &'static str) -> Result<T, LineRefusal> {
    value.ok_or(LineRefusal::MissingField { field })
}

fn text(value: Option<String>, field: &'static str) -> Result<Option<String>, LineRefusal> {
    match value {
        Some(text) if text.chars().any(char::is_control) => Err(LineRefusal::WrongText { field }),
        text => Ok(text.filter(|text| !text.trim().is_empty())),
    }
}

impl ImportLine {
    pub const fn id(&self) -> Uuid {
        self.id
    }

    /// `country` reads a phone number written without `+`.
    pub fn into_person(self, country: DefaultCountry) -> Result<ImportedPerson, LineRefusal> {
        if self.v != VERSION {
            return Err(LineRefusal::UnknownVersion);
        }
        if matches!(
            self.state,
            ImportedState::Merged { .. } | ImportedState::Erased
        ) {
            return self.without_data();
        }
        let state = match self.state {
            ImportedState::Leaving { asked_at, until } => {
                if until < asked_at {
                    return Err(LineRefusal::ReturnBeforeRequest);
                }
                ImportedState::Leaving {
                    asked_at: asked_at.trunc_subsecs(6),
                    until: until.trunc_subsecs(6),
                }
            }
            other => other,
        };
        let mut left_out = Vec::new();
        let mut contacts = Vec::new();
        for line in required(self.contacts.flatten(), "contacts")? {
            match line.read(country)? {
                Ok(contact) => contacts.push(contact),
                Err(note) => left_out.push(note),
            }
        }
        let hash = required(self.password_hash, "password_hash")?;
        let password = hash
            .as_ref()
            .and_then(|hash| ImportedPassword::from_hash(hash.expose_secret()));
        if hash.is_some() && password.is_none() {
            left_out.push(Note::PasswordNotAccepted);
        }
        let name = text(required(self.name, "name")?, "name")?;
        Ok(ImportedPerson {
            id: self.id,
            state,
            display_name: name.map(ImportedName),
            locale: text(required(self.locale, "locale")?, "locale")?,
            created_at: required(self.created_at.flatten(), "created_at")?,
            contacts,
            password,
            password_version: self.password_version.flatten(),
            memberships: required(self.memberships.flatten(), "memberships")?
                .into_iter()
                .map(MembershipLine::read)
                .collect(),
            consents: required(self.consents.flatten(), "consents")?
                .into_iter()
                .map(ConsentLine::read)
                .collect(),
            left_out,
        })
    }

    fn without_data(self) -> Result<ImportedPerson, LineRefusal> {
        let extra = [
            ("name", self.name.is_some()),
            ("locale", self.locale.is_some()),
            ("created_at", self.created_at.is_some()),
            ("contacts", self.contacts.is_some()),
            ("password_hash", self.password_hash.is_some()),
            ("password_version", self.password_version.is_some()),
            ("memberships", self.memberships.is_some()),
            ("consents", self.consents.is_some()),
        ];
        if let Some((field, _)) = extra.into_iter().find(|(_, is_given)| *is_given) {
            return Err(LineRefusal::ExtraField { field });
        }
        Ok(ImportedPerson::without_data(self.id, self.state))
    }
}

impl ImportAdapter for ImportLine {
    type Error = LineRefusal;

    fn person_id(&self) -> Uuid {
        self.id()
    }

    fn into_imported_person(self, country: DefaultCountry) -> Result<ImportedPerson, Self::Error> {
        self.into_person(country)
    }
}

impl ContactLine {
    fn read(self, country: DefaultCountry) -> Result<Result<ImportedContact, Note>, LineRefusal> {
        let standing = match (self.used_for, self.proved_at) {
            (ContactUse::SignIn, Some(at)) => Standing::Proved { at },
            (ContactUse::SignIn, None) => Standing::Typed,
            (ContactUse::Former, Some(proved_at)) => Standing::Former { proved_at },
            (ContactUse::Former, None) => return Err(LineRefusal::FormerNotProved),
        };
        let contact = match self.kind {
            ContactKind::Email => Email::parse(&self.value).map(Contact::from),
            ContactKind::Phone => Phone::parse(&self.value, country).map(Contact::from),
        };
        Ok(match contact {
            Ok(contact) => Ok(ImportedContact { contact, standing }),
            Err(why) => Err(Note::AddressNotAccepted { why }),
        })
    }
}

impl MembershipLine {
    fn read(self) -> ImportedMembership {
        ImportedMembership {
            tenant_id: self.organization,
            suspended: self.state == MembershipState::Suspended,
            requires_second_factor: self.requires_second_factor,
            roles: self
                .roles
                .into_iter()
                .map(|line| ImportedRole {
                    role: line.role,
                    place: line.place,
                })
                .collect(),
        }
    }
}

impl ConsentLine {
    fn read(self) -> ImportedConsent {
        ImportedConsent {
            document: DocumentKey {
                organization: self.organization,
                code: self.document,
            },
            version: self.version,
            language: self.language,
            method: self.method,
            accepted_at: self.accepted_at,
            withdrawn_at: self.withdrawn_at,
        }
    }
}
