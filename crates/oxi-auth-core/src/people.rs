//! A person, their membership in an organization, and what is needed to create both.
//!
//! A person belongs to no organization. A [`Member`] is a person at one organization, and every
//! sign-in, session, and right starts from it.

use std::fmt;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::contact::Contact;
use crate::error::{AuthError, AuthResult};
use crate::imported_password::IMPORTED_PREFIX;
use crate::mail::Language;
use crate::password::MAX_PHC_BYTES;
use crate::rights::{MembershipStatus, PersonStatus};
use crate::secret::SecretString;
use crate::text::{MAX_DISPLAY_NAME_CHARS, check_single_line};

/// Validate a person's display name (1..=200 chars, no control, line-break, or bidi characters).
pub fn validate_display_name(raw: &str) -> AuthResult<&str> {
    check_single_line(raw, "display_name", MAX_DISPLAY_NAME_CHARS)
}

/// Validate and normalize a person's BCP-47 locale tag (such as `kk` or `en-us`).
pub fn validate_locale(raw: &str) -> AuthResult<Language> {
    raw.parse()
}

/// One person of a project, wherever they take part.
#[derive(Clone, PartialEq, Eq)]
pub struct Person {
    pub id: Uuid,
    pub status: PersonStatus,
    pub display_name: Option<String>,
    /// `None` while the name is only what an external provider reported.
    pub name_confirmed_at: Option<DateTime<Utc>>,
    /// Language of letters and screens, for example `kk`.
    pub locale: Option<String>,
    /// Grows when every session of the person has to end.
    pub security_epoch: u64,
    /// The record that took this one over.
    pub merged_into: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Person")
            .field("id", &self.id)
            .field("status", &self.status)
            .field("security_epoch", &self.security_epoch)
            .finish_non_exhaustive()
    }
}

/// What the project decides about its people. Employees and visitors are two installations of the
/// module, so each kind of people has rules of its own. Everything is off until it is turned on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeopleRules {
    /// A letter after a sign-in from a device the person has not used before. Turn it on for
    /// employees. Letters about a change of the account go to everybody.
    pub new_device_letters: bool,
    /// Say openly that nobody signs in with an address, when a code is asked for. A stranger can
    /// then find out who has an account, so every such answer counts against their network.
    pub tells_unknown_address: bool,
    /// Tell the masked email a code went to when signing in by a name of the project, and say
    /// openly when nobody has that name. Requires `tells_unknown_address`: a masked address in the
    /// answer tells who exists, and numbers on cards often run in order.
    pub shows_masked_email: bool,
    /// People do not change their own addresses, only an employee does it for them.
    pub addresses_by_employee_only: bool,
}

impl PeopleRules {
    /// Refuse to start with rules that contradict each other.
    pub fn validate(&self) -> AuthResult<()> {
        if self.shows_masked_email && !self.tells_unknown_address {
            return Err(AuthError::InvalidConfig(
                "people rules: shows_masked_email requires tells_unknown_address".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A person at one organization.
#[derive(Clone, PartialEq, Eq)]
pub struct Member {
    pub tenant_id: Uuid,
    pub membership_id: Uuid,
    pub person_id: Uuid,
    pub status: MembershipStatus,
    pub person_status: PersonStatus,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    /// Grows when the rights of the person here change.
    pub version: u64,
    /// Grows when the sessions of the person here have to end.
    pub session_epoch: u64,
    /// Grows when every session of the person has to end.
    pub person_epoch: u64,
    pub requires_second_factor: bool,
    /// This membership may sign in and refresh only from a trusted network or computer.
    pub only_from_trusted: bool,
    /// Since when the organization waits for somebody of its own to confirm that it was the person
    /// who set a new password. Until then they do not sign in here.
    pub recovery_pending_since: Option<DateTime<Utc>>,
}

impl Member {
    /// Whether the person may sign in here. A status this version does not know says no.
    pub fn is_active(&self) -> bool {
        self.person_status == PersonStatus::Active && self.status == MembershipStatus::Active
    }
}

impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Member")
            .field("tenant_id", &self.tenant_id)
            .field("membership_id", &self.membership_id)
            .field("person_id", &self.person_id)
            .field("status", &self.status)
            .field("person_status", &self.person_status)
            .finish_non_exhaustive()
    }
}

/// What a password sign-in needs to know. The digest does not leave the room of sign-in.
#[derive(Debug, Clone)]
pub struct PasswordSubject {
    pub member: Member,
    /// `None` for somebody who signs in another way.
    pub password: Option<StoredPassword>,
    /// Set when the matched contact came unproved from an older system (`awaits_proof`).
    /// The person must prove this contact with a one-time code before a session is opened.
    pub awaiting_contact: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub struct StoredPassword {
    /// Argon2id digest in PHC form, or a hash accepted by `mark_imported_hash`.
    pub hash: SecretString,
    /// Grows with every new password, not with a stronger digest of the same one.
    pub version: u64,
    pub must_change: bool,
}

/// A person to be created.
#[derive(Debug, Clone, Default)]
pub struct NewPerson {
    pub display_name: Option<NewName>,
    pub locale: Option<String>,
    pub contacts: Vec<NewContact>,
    /// Digest of the password, if the person has chosen one.
    pub password_hash: Option<SecretString>,
}

impl NewPerson {
    /// Validate optional display name, locale, and stored password hash envelope before persistence.
    pub fn validate(&self) -> AuthResult<()> {
        if let Some(name) = &self.display_name {
            name.validate()?;
        }
        if let Some(locale) = &self.locale {
            validate_locale(locale)?;
        }
        if let Some(hash) = &self.password_hash {
            let max_stored = MAX_PHC_BYTES + IMPORTED_PREFIX.len();
            let raw = hash.expose_secret();
            if raw.is_empty() || raw.len() > max_stored || raw.chars().any(char::is_control) {
                return Err(AuthError::WeakPasswordHash(
                    "stored password hash is empty, oversized, or contains control characters"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// A name and where it came from.
#[derive(Clone, PartialEq, Eq)]
pub struct NewName {
    pub text: String,
    /// Typed or approved by the person, and not only reported by an external provider.
    pub confirmed: bool,
}

impl NewName {
    /// Construct a validated display name (trimmed, 1..=200 chars, no control/line-break/bidi chars).
    pub fn new(text: impl Into<String>, confirmed: bool) -> AuthResult<Self> {
        let raw = text.into();
        let clean = validate_display_name(&raw)?.to_owned();
        Ok(Self {
            text: clean,
            confirmed,
        })
    }

    /// Validate an existing [`NewName`] before persistence.
    pub fn validate(&self) -> AuthResult<&str> {
        validate_display_name(&self.text)
    }
}

impl fmt::Debug for NewName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewName([REDACTED])")
    }
}

/// An address somebody has proved to be theirs, good for one new person.
///
/// Only this module makes one, out of a code or an invitation that reached the address. Without it
/// a project could write down any address as proved, and with it take over the mail of a stranger.
#[derive(Debug, PartialEq, Eq)]
pub struct ProvedContact {
    contact: Contact,
    proved_at: DateTime<Utc>,
}

impl ProvedContact {
    pub(crate) const fn new(contact: Contact, proved_at: DateTime<Utc>) -> Self {
        Self { contact, proved_at }
    }

    pub const fn contact(&self) -> &Contact {
        &self.contact
    }
}

/// A contact of a person to be created. Only a proved one is unique and signs in.
#[derive(Debug, Clone)]
pub struct NewContact {
    contact: Contact,
    proved_at: Option<DateTime<Utc>>,
    primary: bool,
}

impl NewContact {
    /// The main address of a person who has just proved it.
    pub fn proved(address: ProvedContact) -> Self {
        Self {
            contact: address.contact,
            proved_at: Some(address.proved_at),
            primary: true,
        }
    }

    /// An address somebody typed or a provider reported.
    pub const fn unverified(contact: Contact) -> Self {
        Self {
            contact,
            proved_at: None,
            primary: false,
        }
    }

    /// The main address of a person who comes from another system, where it was proved at
    /// `proved_at`, or of the first owner of an organization. Nobody checks it here, so never use
    /// it for an address from a sign-up form.
    pub const fn imported(contact: Contact, proved_at: DateTime<Utc>) -> Self {
        Self {
            contact,
            proved_at: Some(proved_at),
            primary: true,
        }
    }

    /// Another address next to the main one of its kind.
    #[must_use]
    pub const fn secondary(mut self) -> Self {
        self.primary = false;
        self
    }

    pub const fn contact(&self) -> &Contact {
        &self.contact
    }

    pub const fn proved_at(&self) -> Option<DateTime<Utc>> {
        self.proved_at
    }

    pub const fn is_primary(&self) -> bool {
        self.primary
    }
}

/// How a person joins an organization.
#[derive(Debug, Clone)]
pub struct NewMembership {
    pub tenant_id: Uuid,
    pub requires_second_factor: bool,
    /// Without a role the person may do only what everybody may with their own account.
    pub role: Option<StartingRole>,
}

/// The role a new member starts with. The one of an invitation is given when it is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartingRole {
    /// Owner of the whole organization, also when the person comes back after leaving. No rule is
    /// asked: only a command of the server does this, never a person.
    OwnerByServer,
}

/// One membership of a person, without the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub tenant_id: Uuid,
    pub membership_id: Uuid,
    pub status: MembershipStatus,
}

/// Who the person behind a number is now, for a project that is about to write a row about them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonNow {
    /// Still this record. A blocked person cannot come in, and rows about them can be written.
    Same { blocked: bool },
    /// The record was joined into this one. New rows belong there.
    Merged { into: Uuid, blocked: bool },
    /// Asked to be erased and may come back until then.
    Leaving {
        /// The record that is leaving: another number when the asked one was joined into it.
        record: Uuid,
        /// Not every release knows the moment.
        until: Option<DateTime<Utc>>,
    },
    /// Nothing about them may be written any more.
    Erased,
}

impl PersonNow {
    /// `record` is where the joined records of `asked` end.
    pub fn of(
        asked: Uuid,
        record: Uuid,
        status: PersonStatus,
        until: Option<DateTime<Utc>>,
    ) -> AuthResult<Self> {
        let blocked = status == PersonStatus::Blocked;
        match status {
            PersonStatus::Active | PersonStatus::Blocked if record == asked => {
                Ok(Self::Same { blocked })
            }
            PersonStatus::Active | PersonStatus::Blocked => Ok(Self::Merged {
                into: record,
                blocked,
            }),
            PersonStatus::Leaving => Ok(Self::Leaving { record, until }),
            PersonStatus::Erased => Ok(Self::Erased),
            // A newer release may close people in a way this one does not know.
            PersonStatus::Merged | PersonStatus::Unrecognized => Err(AuthError::Serialization(
                "a person in a state this version does not know".to_owned(),
            )),
        }
    }
}

/// How a contact or an external account may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntranceUse {
    SignIn,
    /// It came with a record that was merged into this one. Nobody else can take it, and it does not
    /// sign in.
    Former,
    /// It came unproved from an older system. The owner of the record proves it with the old
    /// password and a code together: the older system may have a typing mistake here, and then the
    /// reader of the letter is a stranger.
    AwaitsProof,
    /// Written by a newer version. It does not sign in.
    Unrecognized,
}

impl EntranceUse {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::Former => "former",
            Self::AwaitsProof => "awaits_proof",
            Self::Unrecognized => "unrecognized",
        }
    }
}

impl From<&str> for EntranceUse {
    fn from(code: &str) -> Self {
        match code {
            "sign_in" => Self::SignIn,
            "former" => Self::Former,
            "awaits_proof" => Self::AwaitsProof,
            _ => Self::Unrecognized,
        }
    }
}

/// A contact as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredContact {
    pub id: Uuid,
    pub person_id: Uuid,
    pub contact: Contact,
    pub verified_at: Option<DateTime<Utc>>,
    pub is_primary: bool,
    pub used_for: EntranceUse,
    /// When this contact is scheduled to be removed automatically, if waiting out the grace period.
    pub leaves_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_email_requires_telling_unknown_addresses() {
        assert!(PeopleRules::default().validate().is_ok());
        assert!(
            PeopleRules {
                tells_unknown_address: true,
                shows_masked_email: true,
                ..PeopleRules::default()
            }
            .validate()
            .is_ok()
        );
        let refused = PeopleRules {
            shows_masked_email: true,
            ..PeopleRules::default()
        }
        .validate();
        assert!(matches!(refused, Err(AuthError::InvalidConfig(_))));
    }
}
