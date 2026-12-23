//! Fail-closed batch rollback and structured batch report types for universal people imports.
//!
//! Every report holds only UUIDs, counts, and constant reason codes — never names, addresses, or
//! password hashes.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use uuid::Uuid;

use super::{ImportAnswer, ImportRefusal, ImportResult, LineRefusal, Note, Part, SignInOutlook};

/// Why one imported person from a batch cannot be rolled back automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackSkipReason {
    /// The person has already signed in (`first_signed_in_at IS NOT NULL`).
    SignedIn,
    /// The person has at least one native or exchanged/bridge session.
    HasSessions,
    /// The person's `security_epoch` changed after import (password reset, sign-out everywhere, etc.).
    SecurityEpochChanged,
    /// The person was merged with another record or another record merged into them.
    HasMerge,
    /// The person has an erasure request or erasure record.
    HasErasure,
    /// The person is already erased (`status = 'erased'`).
    AlreadyErased,
    /// The person's status, display name, locale, or password changed after import.
    ProfileChanged,
    /// The person's contacts were added, removed, verified, or scheduled for removal after import.
    ContactsChanged,
    /// The person has enrolled second factors, external accounts, or a screen PIN.
    HasFactors,
    /// The person's memberships, roles, personal permissions, delegations, keys, or accepted
    /// invitations changed after import.
    MembershipsOrActivityChanged,
    /// A later import batch updated this person after the target batch.
    UpdatedByLaterBatch,
    /// Rolling back this person would leave an organization without a permanent owner.
    LastOwner,
}

/// One imported person skipped during batch rollback. Holds only UUID and reason codes (zero PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedActivePerson {
    pub person_id: Uuid,
    pub reasons: BTreeSet<RollbackSkipReason>,
}

/// Controls dry-run and fail-closed handling of active/changed people during batch rollback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RollbackOptions {
    /// Inspect and report what would be rolled back or skipped without writing to the database.
    pub dry_run: bool,
    /// When `false` (default, fail-closed), any active or modified person in the batch aborts
    /// the entire rollback with zero database writes so the operator sees the exact list first.
    /// When `true`, active/modified people stay untouched and only eligible people are rolled back.
    pub skip_active: bool,
}

/// Structured outcome of rolling back one import batch. Zero PII: UUIDs, counts, and codes only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackReport {
    pub batch_id: Uuid,
    pub dry_run: bool,
    /// Total `imported_person` rows belonging to `batch_id`.
    pub found: u64,
    /// People in the batch eligible for rollback (untouched since import and not last owner).
    pub eligible: u64,
    /// People actually rolled back (`0` when `dry_run = true` or `aborted = true`).
    pub rolled_back: u64,
    /// `true` when `skipped_active` is non-empty and `skip_active` was `false` (zero DB writes).
    pub aborted: bool,
    /// Every person in the batch who was skipped, together with all fail-closed reasons.
    pub skipped_active: Vec<SkippedActivePerson>,
}

/// Classification of a refusal code for the structured batch summary (`conflicts` vs `errors`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalClass {
    Conflict,
    Error,
}

impl RefusalClass {
    /// Classify a refusal code name (`snake_case`) as either a data conflict or an input/reference error.
    pub fn of_code(code: &str) -> Self {
        match code {
            "address_taken" | "number_taken" | "person_twice" | "erase_here" | "merge_here"
            | "last_owner" | "another_salt" | "busy" => Self::Conflict,
            _ => Self::Error,
        }
    }

    pub const fn of_import_refusal(refusal: &ImportRefusal) -> Self {
        match refusal {
            ImportRefusal::AddressTaken { .. }
            | ImportRefusal::NumberTaken
            | ImportRefusal::EraseHere
            | ImportRefusal::MergeHere
            | ImportRefusal::LastOwner { .. }
            | ImportRefusal::AnotherSalt
            | ImportRefusal::Busy => Self::Conflict,
            ImportRefusal::UnknownPerson { .. }
            | ImportRefusal::UnknownOrganization { .. }
            | ImportRefusal::OrganizationTwice { .. }
            | ImportRefusal::UnknownRole { .. }
            | ImportRefusal::UnknownDocument
            | ImportRefusal::ReturnBeforeRequest
            | ImportRefusal::NotStored => Self::Error,
        }
    }

    pub const fn of_line_refusal(_refusal: &LineRefusal) -> Self {
        Self::Error
    }
}

/// Structured, zero-PII summary report emitted by an import run (`--dry-run` or real write).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportBatchReport {
    /// Batch identifier persisted in `imported_person.batch_id` on real writes; `None` on dry-run.
    pub batch_id: Option<Uuid>,
    pub dry_run: bool,
    /// Convenience inverse of `dry_run` (`false` on dry-run, `true` on real write).
    pub written: bool,
    pub lines: u64,
    /// Records that would be (or were) created.
    pub would_create: u64,
    /// Records that would be (or were) updated.
    pub would_update: u64,
    /// Records actually created (`0` during `dry_run`).
    pub created: u64,
    /// Records actually updated (`0` during `dry_run`).
    pub updated: u64,
    /// Records already present in the database with no changes needed.
    pub already_imported: u64,
    /// Alias of `already_imported`.
    pub unchanged: u64,
    /// Total records skipped due to conflicts or input/reference errors (`conflicts + errors`).
    pub skipped: u64,
    /// Count of conflict refusals (duplicate address, existing non-imported UUID, duplicate ID,
    /// merge/erase/last-owner/salt conflicts, lock contention).
    pub conflicts: u64,
    /// Count of input, schema, reference, or storage errors.
    pub errors: u64,
    /// Exact breakdown of every refusal code.
    pub refused: BTreeMap<String, u64>,
    /// Count of fields preserved from local changes since the previous import.
    pub kept: BTreeMap<String, u64>,
    /// Count of omitted non-fatal items (e.g. rejected password hashes or malformed contacts).
    pub left_out: BTreeMap<String, u64>,
    /// Post-import sign-in outlook distribution across accepted records.
    pub sign_in: BTreeMap<String, u64>,
}

impl ImportBatchReport {
    /// Build a zero-PII batch summary from collected per-record counts.
    pub fn new(
        batch_id: Option<Uuid>,
        dry_run: bool,
        lines: u64,
        counts: ImportReportCounts,
    ) -> Self {
        let mut conflicts = 0u64;
        let mut errors = 0u64;
        for (code, &n) in &counts.refused {
            match RefusalClass::of_code(code) {
                RefusalClass::Conflict => conflicts = conflicts.saturating_add(n),
                RefusalClass::Error => errors = errors.saturating_add(n),
            }
        }
        let skipped = conflicts.saturating_add(errors);
        Self {
            batch_id: if dry_run { None } else { batch_id },
            dry_run,
            written: !dry_run,
            lines,
            would_create: counts.created,
            would_update: counts.updated,
            created: if dry_run { 0 } else { counts.created },
            updated: if dry_run { 0 } else { counts.updated },
            already_imported: counts.unchanged,
            unchanged: counts.unchanged,
            skipped,
            conflicts,
            errors,
            refused: counts.refused,
            kept: counts.kept,
            left_out: counts.left_out,
            sign_in: counts.sign_in,
        }
    }
}

/// Mutable accumulator feeding [`ImportBatchReport::new`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReportCounts {
    pub created: u64,
    pub updated: u64,
    pub unchanged: u64,
    pub refused: BTreeMap<String, u64>,
    pub kept: BTreeMap<String, u64>,
    pub left_out: BTreeMap<String, u64>,
    pub sign_in: BTreeMap<String, u64>,
}

impl ImportReportCounts {
    /// Record one refusal by its constant snake_case code.
    pub fn record_refusal_code(&mut self, code: impl Into<String>) {
        *self.refused.entry(code.into()).or_default() += 1;
    }

    /// Record one [`ImportAnswer`] produced by `ImportStore`.
    pub fn record_answer(&mut self, answer: &ImportAnswer) {
        match answer {
            ImportAnswer::Refused(refusal) => {
                let code = refusal_code(refusal);
                self.record_refusal_code(code);
            }
            ImportAnswer::Done {
                result,
                kept,
                left_out,
                outlook,
            } => {
                match result {
                    ImportResult::Created => self.created += 1,
                    ImportResult::Updated => self.updated += 1,
                    ImportResult::Unchanged => self.unchanged += 1,
                }
                *self
                    .sign_in
                    .entry(outlook_code(*outlook).to_owned())
                    .or_default() += 1;
                for part in kept {
                    *self.kept.entry(part_code(*part).to_owned()).or_default() += 1;
                }
                for note in left_out {
                    let name = match note {
                        Note::AddressNotAccepted { why } => why.code(),
                        Note::AddressOfAnother { .. } => "address_of_another",
                        Note::PasswordNotAccepted => "password_not_accepted",
                    };
                    *self.left_out.entry(name.to_owned()).or_default() += 1;
                }
            }
        }
    }
}

const fn refusal_code(refusal: &ImportRefusal) -> &'static str {
    match refusal {
        ImportRefusal::AddressTaken { .. } => "address_taken",
        ImportRefusal::NumberTaken => "number_taken",
        ImportRefusal::EraseHere => "erase_here",
        ImportRefusal::MergeHere => "merge_here",
        ImportRefusal::UnknownPerson { .. } => "unknown_person",
        ImportRefusal::UnknownOrganization { .. } => "unknown_organization",
        ImportRefusal::OrganizationTwice { .. } => "organization_twice",
        ImportRefusal::UnknownRole { .. } => "unknown_role",
        ImportRefusal::UnknownDocument => "unknown_document",
        ImportRefusal::LastOwner { .. } => "last_owner",
        ImportRefusal::AnotherSalt => "another_salt",
        ImportRefusal::ReturnBeforeRequest => "return_before_request",
        ImportRefusal::Busy => "busy",
        ImportRefusal::NotStored => "not_stored",
    }
}

const fn outlook_code(outlook: SignInOutlook) -> &'static str {
    match outlook {
        SignInOutlook::Password => "password",
        SignInOutlook::CodeOnly => "code_only",
        SignInOutlook::PasswordAndProof => "password_and_proof",
        SignInOutlook::NeedsHelp => "needs_help",
        SignInOutlook::NoMembership => "no_membership",
        SignInOutlook::Blocked => "blocked",
        SignInOutlook::Merged => "merged",
        SignInOutlook::Erased => "erased",
    }
}

const fn part_code(part: Part) -> &'static str {
    match part {
        Part::State => "state",
        Part::Name => "name",
        Part::Locale => "locale",
        Part::Contacts => "contacts",
        Part::Password => "password",
        Part::Memberships => "memberships",
    }
}
