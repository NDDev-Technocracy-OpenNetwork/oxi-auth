//! Moving people here from an older system that keeps running meanwhile.
//!
//! The same input is brought again and again until the older system stops, so every record is a
//! full state and never a difference. For each part of a person [`decide`] compares three values:
//!
//! | what the last import wrote | what comes now | what is here | outcome |
//! |---|---|---|---|
//! | | same as here | | nothing to do |
//! | same as here | another | | the new value is taken |
//! | another | another | changed here | ours stays, and the answer names the part |
//!
//! What the last import wrote is kept as [`Written`]: digests that only this server can compute.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::code::Code;
use crate::consent::{DocumentKey, Language, VersionLabel};
use crate::contact::{Contact, ContactError, DefaultCountry};
use crate::imported_password::mark_imported_hash;
use crate::secret::SecretString;

mod decide;
mod here;
mod line;
mod rollback;
mod written;

pub use decide::{
    Changes, ConsentToAdd, ContactToAdd, Decision, MembershipChange, PasswordChange, decide,
};
pub use here::{
    ConsentHere, MembershipHere, OrganizationHere, Owners, PersonHere, Rehearsal, Surroundings,
};
pub use line::{ImportLine, LineRefusal};
pub use rollback::{
    ImportBatchReport, ImportReportCounts, RefusalClass, RollbackOptions, RollbackReport,
    RollbackSkipReason, SkippedActivePerson,
};
pub use written::{ImportKey, Written};

/// Universal adapter turning one record from any legacy system into a canonical
/// [`ImportedPerson`] for [`ImportStore`](crate::ports::ImportStore).
///
/// [`ImportLine`] implements this trait for the built-in `v = 1` JSONL interchange format;
/// projects with another legacy schema can implement it directly on their own export rows without
/// modifying `oxi-auth-core`.
pub trait ImportAdapter {
    type Error;

    /// Stable person UUID carried over from the source system.
    fn person_id(&self) -> Uuid;

    /// Validate and normalize one source record into a canonical [`ImportedPerson`].
    fn into_imported_person(self, country: DefaultCountry) -> Result<ImportedPerson, Self::Error>;
}

/// A person as the older system knows them now.
#[derive(Debug, Clone)]
pub struct ImportedPerson {
    /// The number stays: tables of the project point at it.
    pub id: Uuid,
    pub state: ImportedState,
    pub display_name: Option<ImportedName>,
    pub locale: Option<String>,
    pub created_at: DateTime<Utc>,
    /// The first proved one of each kind becomes the main one.
    pub contacts: Vec<ImportedContact>,
    pub password: Option<ImportedPassword>,
    /// Number of the password in the older system, for a project that still accepts its old tokens
    /// by it. Without one the count starts here.
    pub password_version: Option<u64>,
    pub memberships: Vec<ImportedMembership>,
    pub consents: Vec<ImportedConsent>,
    /// What could not be read and is left out, for the answer.
    pub left_out: Vec<Note>,
}

impl ImportedPerson {
    /// A number and a state, for somebody who is merged or erased.
    pub fn without_data(id: Uuid, state: ImportedState) -> Self {
        Self {
            id,
            state,
            display_name: None,
            locale: None,
            created_at: DateTime::UNIX_EPOCH,
            contacts: Vec::new(),
            password: None,
            password_version: None,
            memberships: Vec::new(),
            consents: Vec::new(),
            left_out: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportedState {
    Active,
    Blocked,
    /// Waiting to be erased in the older system, with the original request and return dates.
    Leaving {
        asked_at: DateTime<Utc>,
        until: DateTime<Utc>,
    },
    /// The number leads to the record that stayed, and that one was never merged itself. Such a
    /// merge cannot be undone here.
    Merged {
        into: Uuid,
    },
    /// Nothing but the number is known, and it is never given to anybody else.
    Erased,
}

/// A name the person had approved in the older system.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportedName(pub String);

impl fmt::Debug for ImportedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImportedName([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedContact {
    pub contact: Contact,
    pub standing: Standing,
}

/// What an address was worth in the older system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It signs in.
    Proved { at: DateTime<Utc> },
    /// The person typed it and never proved it. It does not sign in until they do.
    Typed,
    /// It came from a record that was merged into this one. It stays taken and does not sign in.
    Former { proved_at: DateTime<Utc> },
}

/// A hash of the older system, checked and marked by [`mark_imported_hash`]. There is no other way
/// to make one.
#[derive(Debug, Clone)]
pub struct ImportedPassword(SecretString);

impl ImportedPassword {
    /// `None` when the text is not a password this module can check.
    pub fn from_hash(hash: &str) -> Option<Self> {
        mark_imported_hash(hash).map(|marked| Self(SecretString::new(marked)))
    }

    /// As it goes to the storage.
    pub const fn marked(&self) -> &SecretString {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedMembership {
    pub tenant_id: Uuid,
    pub suspended: bool,
    pub requires_second_factor: bool,
    pub roles: Vec<ImportedRole>,
}

/// A role at a place of the organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedRole {
    /// Code of the role, its number, or [`OWNER`].
    pub role: String,
    pub place: Uuid,
}

/// Names the role of the owner, which has no code. Its place is the whole organization.
pub const OWNER: &str = "owner";

/// Everything an import says about a person at one organization, with roles by their numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipTerms {
    pub suspended: bool,
    pub requires_second_factor: bool,
    pub roles: BTreeSet<RoleAt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RoleAt {
    pub role: Uuid,
    pub place: Uuid,
}

/// Something the person accepted in the older system, and maybe took back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedConsent {
    pub document: DocumentKey,
    pub version: VersionLabel,
    pub language: Language,
    pub method: Code,
    pub accepted_at: DateTime<Utc>,
    pub withdrawn_at: Option<DateTime<Utc>>,
}

/// A part of a person that is compared and changed on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    State,
    Name,
    Locale,
    Contacts,
    Password,
    Memberships,
}

/// Something that did not come along. The person is imported without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "left_out", rename_all = "snake_case")]
pub enum Note {
    /// The address does not fit the rule of this module.
    AddressNotAccepted { why: ContactError },
    /// An unproved address that somebody else has proved, or that came with somebody else before.
    AddressOfAnother { person: Uuid },
    /// The hash cannot be checked here, so it is no password.
    PasswordNotAccepted,
}

/// Why nothing was written about this person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "refused", rename_all = "snake_case")]
pub enum ImportRefusal {
    /// Two people with one proved address. The project decides what to do with them.
    AddressTaken {
        person: Uuid,
    },
    /// A person with this number is here and did not come from an import.
    NumberTaken,
    /// The older system has erased somebody who lives on here: ask for an erasure here.
    EraseHere,
    /// Merged in the older system, and changed here since the last import: ask for a merge here.
    MergeHere,
    /// The record that stayed is not here, or was merged itself.
    UnknownPerson {
        person: Uuid,
    },
    UnknownOrganization {
        organization: Uuid,
    },
    /// The same organization twice in one record.
    OrganizationTwice {
        organization: Uuid,
    },
    /// The organization has no such role or no such place.
    UnknownRole {
        organization: Uuid,
    },
    /// The document, the version, or the language was never published here.
    UnknownDocument,
    /// Nobody would own the organization any more.
    LastOwner {
        organization: Uuid,
    },
    /// The last import was made with another salt, so nobody can tell what was changed here.
    AnotherSalt,
    /// The return date of a leaving person is before the request date.
    ReturnBeforeRequest,
    /// Somebody else was changing the person all the time. The next import takes them.
    Busy,
    /// The database refused this record alone.
    NotStored,
}

/// How the person will sign in after the import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInOutlook {
    /// With the password they have.
    Password,
    /// Only with a code: there is no password.
    CodeOnly,
    /// With the old password and a code to the address they never proved.
    PasswordAndProof,
    /// Not by themselves: no proved address, and nothing to prove one with.
    NeedsHelp,
    /// Takes part in no organization, or is suspended in all of them.
    NoMembership,
    Blocked,
    /// With the record that stayed.
    Merged,
    /// Erased, or about to be.
    Erased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportResult {
    Created,
    Updated,
    Unchanged,
}

/// What happened to one record. Holds numbers and codes, never a name or an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportAnswer {
    Refused(ImportRefusal),
    Done {
        result: ImportResult,
        /// Changed here since the last import, so ours stays.
        kept: BTreeSet<Part>,
        left_out: Vec<Note>,
        outlook: SignInOutlook,
    },
}

impl Decision {
    /// Nothing to write, not even next to the person.
    pub fn is_idle(&self) -> bool {
        self.result == ImportResult::Unchanged && self.written.is_none()
    }

    /// What to answer about the record, once the changes are written.
    pub fn answer(&self) -> ImportAnswer {
        ImportAnswer::Done {
            result: self.result,
            kept: self.kept.clone(),
            left_out: self.left_out.clone(),
            outlook: self.outlook,
        }
    }
}
