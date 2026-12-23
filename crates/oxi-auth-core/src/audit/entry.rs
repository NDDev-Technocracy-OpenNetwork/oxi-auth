//! One entry of the audit log: who did what, on whose behalf, on what ground, and how it ended.
//!
//! An entry holds numbers and codes, never text. There is no field for a name, an address, a
//! content of a card, or a reason in words, so none of them gets here by a mistake of a caller.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::AuthAuditAction;
use crate::delegation::{Actor, KeyError, check_subject_names};
use crate::rights::{Denial, Source};

/// Prefix of the actions that belong to the module.
const MODULE_ACTIONS: &str = "auth.";
/// Longest JSON of the details. The database has the same limit.
const DETAILS_BYTES: usize = 4096;
/// Maximum encoded length of an [`AuditCursor`] (`<i64 micros>.<hyphenated uuid>`).
const MAX_CURSOR_LEN: usize = 64;
/// Earliest timestamp accepted in audit cursors and time filters (`0001-01-01T00:00:00Z`).
pub const MIN_AUDIT_TIMESTAMP_MICROS: i64 = -62_135_596_800_000_000;
/// Latest timestamp accepted in audit cursors and time filters (`9999-12-31T23:59:59.999999Z`).
pub const MAX_AUDIT_TIMESTAMP_MICROS: i64 = 253_402_300_799_999_999;

/// Whether `at` lies within the 4-digit UTC year range supported by RFC 3339 and PostgreSQL
/// `TIMESTAMPTZ` audit queries (`0001-01-01T00:00:00Z` through `9999-12-31T23:59:59.999999Z`).
#[must_use]
pub fn is_valid_audit_timestamp(at: DateTime<Utc>) -> bool {
    (MIN_AUDIT_TIMESTAMP_MICROS..=MAX_AUDIT_TIMESTAMP_MICROS).contains(&at.timestamp_micros())
}

/// Why something cannot be written to the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuditError {
    #[error("a code is 1 to 100 lowercase ASCII letters, digits, '.', ':', '_' or '-'")]
    NotACode,
    #[error("an action is like `cases.opened`: lowercase words joined by '.', at most 100 bytes")]
    NotAnAction,
    #[error("actions with the prefix `{MODULE_ACTIONS}` belong to the module")]
    Reserved,
    #[error("a subject is named by a kind and an id, both plain ASCII")]
    BadSubject,
    #[error("a cursor is a timestamp in microseconds and an entry id")]
    BadCursor,
    #[error("the details take more than {DETAILS_BYTES} bytes")]
    TooLong,
}

/// A word of a fixed vocabulary: a permission, a reason, a name of a detail.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AuditCode(String);

impl AuditCode {
    /// Stands for a value that was not a code. The value itself is not kept: it may be anything.
    pub fn unreadable() -> Self {
        Self("unreadable".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for AuditCode {
    type Error = AuditError;

    fn try_from(text: &str) -> Result<Self, AuditError> {
        let plain = |byte: u8| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".:_-".contains(&byte)
        };
        if (1..=100).contains(&text.len()) && text.bytes().all(plain) {
            Ok(Self(text.to_owned()))
        } else {
            Err(AuditError::NotACode)
        }
    }
}

/// What was done, such as `auth.login_failed` of the module or `cases.opened` of a project.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ActionCode(String);

impl ActionCode {
    /// An action of the project. The names are its contract with whoever reads the log.
    pub fn of_project(text: &str) -> Result<Self, AuditError> {
        if text.starts_with(MODULE_ACTIONS) {
            return Err(AuditError::Reserved);
        }
        Self::parse(text)
    }

    /// Any valid action code, for querying the log (module actions and actions of other releases
    /// included). Writing a project entry still goes through [`Self::of_project`].
    pub fn parse(text: &str) -> Result<Self, AuditError> {
        let word = |word: &str| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if text.len() <= 100 && text.contains('.') && text.split('.').all(word) {
            Ok(Self(text.to_owned()))
        } else {
            Err(AuditError::NotAnAction)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<AuthAuditAction> for ActionCode {
    fn from(action: AuthAuditAction) -> Self {
        Self(format!("{MODULE_ACTIONS}{}", action.as_str()))
    }
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    Done,
    /// Tried and did not work: a wrong password, an expired code.
    Failed,
    /// Not allowed.
    Refused,
    /// Somebody has to look at it.
    Alert,
}

impl AuditResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Refused => "refused",
            Self::Alert => "alert",
        }
    }
}

/// Who did it, as the log knows them.
///
/// There is no Operator here. What our key does is not written to the log of a client; that it was
/// issued, replaced, or revoked is, with [`AuditActor::System`]. See [`Authorship`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "actor", rename_all = "snake_case")]
pub enum AuditActor {
    Person {
        person: Uuid,
    },
    Service {
        service: Uuid,
    },
    /// Never without the person behind it.
    Agent {
        agent: Uuid,
        delegator: Uuid,
        delegation: Uuid,
    },
    /// The module itself, a server command, or a key of the operator being issued or revoked.
    System,
    /// Nobody known: a sign-in that failed.
    Anonymous,
}

/// Whether an action goes to the log at all. Whoever has an [`Actor`] must look: an entry takes
/// only an [`AuditActor`].
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorship {
    Recorded(AuditActor),
    /// Operator did it. The history of the operator knows what, the log of the client does not.
    LeftToOperator,
}

impl From<&Actor> for Authorship {
    fn from(actor: &Actor) -> Self {
        Self::Recorded(match *actor {
            Actor::Person { person } => AuditActor::Person { person },
            Actor::Service { service } => AuditActor::Service { service },
            Actor::Agent {
                agent,
                delegator,
                delegation,
                ..
            } => AuditActor::Agent {
                agent,
                delegator,
                delegation,
            },
            Actor::System => AuditActor::System,
            Actor::Operator { .. } => return Self::LeftToOperator,
        })
    }
}

/// The card, the case, or anything else it was done with, named by the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditSubject {
    kind: String,
    id: String,
}

impl AuditSubject {
    /// The same names as in a delegation: an address or a name in words does not fit in.
    pub fn new(kind: &str, id: &str) -> Result<Self, AuditError> {
        check_subject_names(kind, id).map_err(|_: KeyError| AuditError::BadSubject)?;
        Ok(Self {
            kind: kind.to_owned(),
            id: id.to_owned(),
        })
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

/// A detail of an entry. Nothing here can hold a text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Detail {
    Id(Uuid),
    Code(AuditCode),
    Codes(Vec<AuditCode>),
    Number(i64),
    Flag(bool),
}

/// One entry, ready to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Microseconds, as the storage keeps them.
    at: DateTime<Utc>,
    pub action: ActionCode,
    pub result: AuditResult,
    pub actor: AuditActor,
    pub session: Option<Uuid>,
    /// The permission it was about, given or missing.
    pub permission: Option<AuditCode>,
    /// The row that gave the permission.
    pub ground: Option<Source>,
    /// Why not.
    pub reason: Option<AuditCode>,
    pub place: Option<Uuid>,
    pub subject: Option<AuditSubject>,
    /// The person it was done to.
    pub target: Option<Uuid>,
    details: BTreeMap<AuditCode, Detail>,
}

impl AuditEntry {
    pub fn new(
        tenant_id: Uuid,
        action: ActionCode,
        result: AuditResult,
        actor: AuditActor,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            tenant_id,
            at: now.trunc_subsecs(6),
            action,
            result,
            actor,
            session: None,
            permission: None,
            ground: None,
            reason: None,
            place: None,
            subject: None,
            target: None,
            details: BTreeMap::new(),
        }
    }

    /// Somebody was refused a right at a place.
    pub fn right_refused(
        tenant_id: Uuid,
        actor: AuditActor,
        permission: &str,
        place: Uuid,
        denial: &Denial,
        now: DateTime<Utc>,
    ) -> Self {
        let code =
            |text: &str| AuditCode::try_from(text).unwrap_or_else(|_| AuditCode::unreadable());
        let action = ActionCode::from(AuthAuditAction::AccessDenied);
        Self::new(tenant_id, action, AuditResult::Refused, actor, now)
            .without(code(permission))
            .because(code(denial.cause_code()))
            .at_place(place)
    }

    pub fn at(&self) -> DateTime<Utc> {
        self.at
    }

    #[must_use]
    pub fn in_session(mut self, session: Option<Uuid>) -> Self {
        self.session = session;
        self
    }

    /// It was allowed, and this is why.
    #[must_use]
    pub fn on_ground(mut self, permission: AuditCode, source: Source) -> Self {
        self.permission = Some(permission);
        self.ground = Some(source);
        self
    }

    /// This permission was missing.
    #[must_use]
    pub fn without(mut self, permission: AuditCode) -> Self {
        self.permission = Some(permission);
        self.ground = None;
        self
    }

    #[must_use]
    pub fn because(mut self, reason: AuditCode) -> Self {
        self.reason = Some(reason);
        self
    }

    #[must_use]
    pub fn at_place(mut self, place: Uuid) -> Self {
        self.place = Some(place);
        self
    }

    #[must_use]
    pub fn with_subject(mut self, subject: AuditSubject) -> Self {
        self.subject = Some(subject);
        self
    }

    #[must_use]
    pub fn done_to(mut self, person: Uuid) -> Self {
        self.target = Some(person);
        self
    }

    pub fn with_detail(mut self, name: AuditCode, value: Detail) -> Result<Self, AuditError> {
        self.details.insert(name, value);
        if self.details_json().to_string().len() > DETAILS_BYTES {
            return Err(AuditError::TooLong);
        }
        Ok(self)
    }

    pub fn details_json(&self) -> serde_json::Value {
        let pairs = self.details.iter().map(|(name, value)| {
            let value = match value {
                Detail::Id(id) => id.to_string().into(),
                Detail::Code(code) => code.as_str().into(),
                Detail::Codes(codes) => codes.iter().map(AuditCode::as_str).collect(),
                Detail::Number(number) => (*number).into(),
                Detail::Flag(flag) => (*flag).into(),
            };
            (name.as_str().to_owned(), value)
        });
        serde_json::Value::Object(pairs.collect())
    }
}

/// An entry as it is read back.
///
/// Codes stay codes here and are never matched with a list: another release may have written them,
/// and one unknown word must not make the log of an organization unreadable.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditRecord {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub action: String,
    pub result: String,
    pub actor_kind: String,
    pub actor_id: Option<Uuid>,
    /// For an agent, the person it acted for and the delegation.
    pub on_behalf_of: Option<Uuid>,
    pub delegation_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub permission: Option<String>,
    pub basis: Option<String>,
    pub basis_id: Option<Uuid>,
    pub reason: Option<String>,
    pub place_id: Option<Uuid>,
    pub subject_kind: Option<String>,
    pub subject_id: Option<String>,
    pub target_id: Option<Uuid>,
    pub details: serde_json::Value,
}

impl AuditRecord {
    /// Where the next page begins.
    pub fn cursor(&self) -> AuditCursor {
        AuditCursor {
            at: self.at,
            id: self.id,
        }
    }
}

/// The last entry of a page. The next page has the entries before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCursor {
    pub at: DateTime<Utc>,
    pub id: Uuid,
}

impl AuditCursor {
    /// Lossless URL-safe representation preserving microsecond precision (`<micros>.<uuid>`).
    pub fn encode(self) -> String {
        format!("{}.{}", self.at.timestamp_micros(), self.id)
    }

    pub fn decode(text: &str) -> Result<Self, AuditError> {
        if text.is_empty() || text.len() > MAX_CURSOR_LEN {
            return Err(AuditError::BadCursor);
        }
        let (micros_text, id_text) = text.split_once('.').ok_or(AuditError::BadCursor)?;
        let micros: i64 = micros_text.parse().map_err(|_| AuditError::BadCursor)?;
        if micros_text != micros.to_string()
            || !(MIN_AUDIT_TIMESTAMP_MICROS..=MAX_AUDIT_TIMESTAMP_MICROS).contains(&micros)
        {
            return Err(AuditError::BadCursor);
        }
        let at = DateTime::from_timestamp_micros(micros).ok_or(AuditError::BadCursor)?;
        if id_text.len() != 36 {
            return Err(AuditError::BadCursor);
        }
        let id = Uuid::parse_str(id_text).map_err(|_| AuditError::BadCursor)?;
        if id_text != id.hyphenated().to_string() {
            return Err(AuditError::BadCursor);
        }
        Ok(Self { at, id })
    }
}

/// Which entries to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditAbout {
    Everything,
    /// Who opened this card, and whatever else was done with it.
    Subject(AuditSubject),
    /// What a person, a service, or an agent did.
    DoneBy(Uuid),
    /// What agents did for this person.
    DoneFor(Uuid),
    /// What was done to this person.
    DoneTo(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditQuery {
    pub about: AuditAbout,
    /// Only entries at these places, for a reader who may not read the whole organization.
    /// When `None`, every place and entries without a place are included.
    pub places: Option<Vec<Uuid>>,
    /// When `places` is `Some`, also include entries without a place (`place_id IS NULL`).
    /// Used when the reader holds `auth.journal.view` at the root while some branch below is
    /// closed or denied. Ignored when `places` is `None`.
    pub include_placeless: bool,
    /// Only entries with this action code.
    pub action: Option<ActionCode>,
    /// Only entries at or after this moment.
    pub since: Option<DateTime<Utc>>,
    /// Only entries at or before this moment.
    pub until: Option<DateTime<Utc>>,
    pub before: Option<AuditCursor>,
    /// From 1 to 500.
    pub limit: u16,
}

impl AuditQuery {
    pub const fn new(about: AuditAbout, limit: u16) -> Self {
        Self {
            about,
            places: None,
            include_placeless: false,
            action: None,
            since: None,
            until: None,
            before: None,
            limit,
        }
    }
}

impl fmt::Display for AuditCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for ActionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
