//! One line of the journal outside the database, and the port to that journal.

use std::collections::BTreeMap;
use std::future::Future;

use crate::code::Code;
use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Version of the line. A line of another version is not skipped: it stops the replay.
pub const JOURNAL_LINE_FORMAT: u32 = 1;
/// Who writes lines from this module.
pub const MODULE_ORIGIN: &str = "oxi-auth";

/// One erasure, written before anything is erased. Numbers only.
///
/// [`Erasure::seal`](super::Erasure::seal) makes a line of the module. An adapter makes one from a
/// foreign line with [`ForeignLine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalLine {
    format: u32,
    erasure: Uuid,
    people: Code,
    person: Uuid,
    /// `None`: whoever wrote the line knows nothing about merges.
    joined: Option<Vec<Uuid>>,
    sealed_at: DateTime<Utc>,
    origin: Code,
    /// Numbers of the project for every person of the line. Only numbers fit here, so an address or
    /// a phone cannot get in.
    project: BTreeMap<Uuid, ProjectNumbers>,
    /// Fields this version does not know. They reach every step.
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// What one person is called in the stores of the project, such as telemetry or search. `None` says
/// that there was no such number.
pub type ProjectNumbers = BTreeMap<Code, Option<Uuid>>;

/// A line that this module did not write, translated by the adapter of the project.
#[derive(Debug, Clone, PartialEq)]
pub struct ForeignLine {
    pub erasure: Uuid,
    /// Kind of people, the schema their numbers belong to.
    pub people: Code,
    pub person: Uuid,
    /// `None` when the writer knows nothing about merges: then the copy of the database is asked.
    pub joined: Option<Vec<Uuid>>,
    pub sealed_at: DateTime<Utc>,
    pub origin: Code,
    pub project: BTreeMap<Uuid, ProjectNumbers>,
    /// Everything else in the line, so that nothing is lost.
    pub rest: Map<String, Value>,
}

/// Why a line cannot be read. The replay stops at it, and the service stays not ready.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LineError {
    #[error("the line has format {found}, this version reads only {JOURNAL_LINE_FORMAT}")]
    UnknownFormat { found: String },
    #[error("the line is damaged: {0}")]
    Damaged(String),
}

/// SHA-256 of a line. The receipt repeats it, so an answer about another line is noticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LineDigest(String);

impl LineDigest {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reconstruct a stored digest read back from PostgreSQL. [`Acknowledged::new`] still checks it
    /// against the digest of the line.
    pub fn from_stored(hex: String) -> Self {
        Self(hex)
    }
}

impl JournalLine {
    pub(super) fn new(
        erasure: Uuid,
        people: Code,
        person: Uuid,
        mut joined: Vec<Uuid>,
        project: BTreeMap<Uuid, ProjectNumbers>,
        now: DateTime<Utc>,
    ) -> Self {
        joined.retain(|number| *number != person);
        joined.sort_unstable();
        joined.dedup();
        Self {
            format: JOURNAL_LINE_FORMAT,
            erasure,
            people,
            person,
            joined: Some(joined),
            sealed_at: now.trunc_subsecs(3),
            origin: const { Code::fixed(MODULE_ORIGIN) },
            project,
            rest: Map::new(),
        }
    }

    /// Read a line of the module.
    ///
    /// Never echoes raw JSON field values in returned errors so untrusted or foreign payloads
    /// cannot leak personal data into recovery stop rows or stderr.
    pub fn from_json(text: &str) -> Result<Self, LineError> {
        let raw: Value = serde_json::from_str(text).map_err(damaged_json)?;
        match raw.get("format") {
            Some(format) if format.as_u64() == Some(u64::from(JOURNAL_LINE_FORMAT)) => {
                serde_json::from_value(raw).map_err(damaged_json)
            }
            Some(other) => Err(LineError::UnknownFormat {
                found: safe_format_label(other),
            }),
            None => Err(LineError::Damaged("it has no format".to_owned())),
        }
    }

    pub fn to_json(&self) -> Result<String, LineError> {
        let value = serde_json::to_value(self).map_err(damaged_json)?;
        Ok(canonical(&value))
    }

    pub fn digest(&self) -> Result<LineDigest, LineError> {
        Ok(LineDigest(hex::encode(Sha256::digest(self.to_json()?))))
    }

    /// The number of the erasure. The journal recognizes a repeated line by it.
    pub fn erasure(&self) -> Uuid {
        self.erasure
    }

    /// Kind of people, the schema their numbers belong to.
    pub fn people(&self) -> &Code {
        &self.people
    }

    pub fn person(&self) -> Uuid {
        self.person
    }

    pub fn joined(&self) -> Option<&[Uuid]> {
        self.joined.as_deref()
    }

    pub fn sealed_at(&self) -> DateTime<Utc> {
        self.sealed_at
    }

    pub fn origin(&self) -> &Code {
        &self.origin
    }

    pub fn project(&self) -> &BTreeMap<Uuid, ProjectNumbers> {
        &self.project
    }

    pub fn rest(&self) -> &Map<String, Value> {
        &self.rest
    }
}

impl From<ForeignLine> for JournalLine {
    fn from(line: ForeignLine) -> Self {
        Self {
            format: JOURNAL_LINE_FORMAT,
            erasure: line.erasure,
            people: line.people,
            person: line.person,
            joined: line.joined,
            sealed_at: line.sealed_at,
            origin: line.origin,
            project: line.project,
            rest: line.rest,
        }
    }
}

/// The journal outside the database, brought by the project.
///
/// The project owns the storage, the signature and the chain of lines. It promises:
///
/// - [`append`](Self::append) answers only when the line would survive the loss of the database
///   and of its machine;
/// - the same line sent again gives the same receipt and no second line. The answer may have been
///   lost, so the module repeats a line until it gets a receipt;
/// - [`read`](Self::read) gives lines in the order they were written, foreign ones included, and
///   never leaves out a line it cannot translate.
#[dynosaur::dynosaur(pub DynErasureJournal = dyn(box) ErasureJournal)]
pub trait ErasureJournal: Send + Sync {
    fn append(
        &self,
        line: &JournalLine,
    ) -> impl Future<Output = Result<Receipt, JournalError>> + Send;

    /// The page after `cursor`; `None` starts from the oldest line.
    fn read(
        &self,
        cursor: Option<&str>,
    ) -> impl Future<Output = Result<JournalPage, JournalError>> + Send;
}

/// The journal has the line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub erasure: Uuid,
    pub line: LineDigest,
    pub stored_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JournalPage {
    pub entries: Vec<JournalEntry>,
    /// Where the next page starts. `None` when the journal has been read to its end.
    pub next: Option<String>,
    /// Lines older than this were removed. `None` when the journal is whole.
    pub complete_since: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JournalEntry {
    Line(JournalLine),
    /// An erasure that cannot be read. `place` finds it in the journal.
    Unreadable {
        place: String,
        why: LineError,
    },
}

/// The journal did not answer. It says nothing about whether the line got there.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the erasure journal failed: {code}")]
pub struct JournalError {
    pub code: Code,
}

/// The journal answered about something else. Nothing is erased on such an answer.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReceiptError {
    #[error("the receipt is for another line")]
    AnotherLine,
    #[error(transparent)]
    Line(#[from] LineError),
}

/// A line the journal has. Only this permits to erase: steps get their orders from it alone.
///
/// ```compile_fail,E0451
/// use oxi_auth_core::erasure::{Acknowledged, JournalLine, Receipt};
/// fn hurry(line: JournalLine, receipt: Receipt) -> Acknowledged {
///     Acknowledged { line, receipt }
/// }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Acknowledged {
    line: JournalLine,
    receipt: Receipt,
}

impl Acknowledged {
    pub fn new(line: JournalLine, receipt: Receipt) -> Result<Self, ReceiptError> {
        if receipt.erasure == line.erasure && receipt.line == line.digest()? {
            Ok(Self { line, receipt })
        } else {
            Err(ReceiptError::AnotherLine)
        }
    }

    /// A line that was read from the journal is there.
    pub(super) fn read_back(line: JournalLine, now: DateTime<Utc>) -> Result<Self, LineError> {
        let receipt = Receipt {
            erasure: line.erasure,
            line: line.digest()?,
            stored_at: now,
        };
        Ok(Self { line, receipt })
    }

    pub fn line(&self) -> &JournalLine {
        &self.line
    }

    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }
}

/// Why a line of the journal has to stay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepLine {
    /// Something still waits: after a restore the step has to be asked again.
    NotFinished,
    /// The list of copies could not be read.
    CopiesUnknown,
    /// This copy still has the person.
    OlderCopy { made_at: DateTime<Utc> },
    /// The term of the project has not passed.
    TermOfProject { until: DateTime<Utc> },
}

/// May the line be removed from the journal? `None` means yes.
///
/// A copy counts from the end of the erasure, not from the line: one made in between still has
/// personal data.
pub fn keep_line(
    finished_at: Option<DateTime<Utc>>,
    copies: Option<&[DateTime<Utc>]>,
    at_least: Duration,
    now: DateTime<Utc>,
) -> Option<KeepLine> {
    let Some(finished_at) = finished_at else {
        return Some(KeepLine::NotFinished);
    };
    let Some(copies) = copies else {
        return Some(KeepLine::CopiesUnknown);
    };
    if let Some(made_at) = copies.iter().min().filter(|made| **made <= finished_at) {
        return Some(KeepLine::OlderCopy { made_at: *made_at });
    }
    let until = finished_at
        .checked_add_signed(at_least.max(Duration::zero()))
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    (now < until).then_some(KeepLine::TermOfProject { until })
}

/// JSON with sorted keys. The digest must not depend on the order in which a version of the module
/// or a database keeps the fields.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(fields) => {
            let sorted: BTreeMap<&String, &Value> = fields.iter().collect();
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(name, value)| format!("{}:{}", Value::from(name.as_str()), canonical(value)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", parts.join(","))
        }
        plain => plain.to_string(),
    }
}

/// Convert a `serde_json::Error` into a fixed category message without echoing raw JSON contents.
fn damaged_json(err: serde_json::Error) -> LineError {
    use serde_json::error::Category;
    let message = match err.classify() {
        Category::Syntax => "invalid json syntax",
        Category::Data => "invalid journal line data",
        Category::Eof => "unexpected end of json",
        Category::Io => "json read error",
    };
    LineError::Damaged(message.to_owned())
}

/// Describe an unknown `format` field safely: integer versions print as digits; all other JSON
/// values print only their type label so untrusted strings cannot carry PII.
fn safe_format_label(value: &Value) -> String {
    if let Some(n) = value.as_u64() {
        n.to_string()
    } else if let Some(n) = value.as_i64() {
        n.to_string()
    } else if value.is_f64() {
        "float".to_owned()
    } else if value.is_string() {
        "string".to_owned()
    } else if value.is_boolean() {
        "bool".to_owned()
    } else if value.is_null() {
        "null".to_owned()
    } else if value.is_array() {
        "array".to_owned()
    } else {
        "object".to_owned()
    }
}
