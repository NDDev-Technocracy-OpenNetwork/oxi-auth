//! Layout of the file: magic, version, header length, JSON header, fingerprints, SHA-256.

use chrono::{DateTime, Utc};
use oxi_auth_core::ports::BreachListKind;
use serde::{Deserialize, Serialize};
use xorf::Descriptor;

pub(super) const MAGIC: [u8; 8] = *b"OXIAUTHB";
/// The only version this build reads and writes.
pub const FORMAT_VERSION: u32 = 1;
/// The public list is split by the first five hexadecimal digits of the SHA-1.
pub const TOTAL_RANGES: u32 = 0x10_0000;
/// Magic, version, and header length.
pub(super) const PREFIX_BYTES: usize = 16;
pub(super) const DIGEST_BYTES: usize = 32;
pub(super) const MAX_HEADER_BYTES: usize = 4096;
/// Upper bound on filter slots (512M fingerprints = 1 GiB filter, >5x the full threshold=100 list),
/// stopping crafted multi-GB sparse files from exhausting memory before checksum verification.
pub(super) const MAX_FINGERPRINTS: u64 = 512 * 1024 * 1024;
/// Three segments of a filter overlap by two.
const EXTRA_SEGMENTS: u64 = 2;

/// Why a file of breached passwords is refused.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum BreachFileError {
    #[error("breached password file does not exist")]
    Missing,
    #[error("breached password file could not be read or written: {0}")]
    Io(std::io::Error),
    #[error("breached password file is empty")]
    Empty,
    #[error("not a breached password file: the leading signature does not match")]
    WrongSignature,
    #[error(
        "breached password file has format version {found}, this server reads only version {FORMAT_VERSION}"
    )]
    UnsupportedVersion { found: u32 },
    #[error(
        "breached password file is {actual} bytes long, expected {expected}: it was cut or extended"
    )]
    WrongLength { expected: u64, actual: u64 },
    #[error("breached password file is damaged: its checksum does not match its content")]
    WrongChecksum,
    #[error("breached password file has an invalid header: {0}")]
    InvalidHeader(String),
    #[error(
        "breached password file covers {collected} of {TOTAL_RANGES} parts of the public list: collect it to the end"
    )]
    Incomplete { collected: u32 },
    #[error("a breached password file needs at least one entry")]
    NoEntries,
    #[error("could not build the filter: {0}")]
    FilterFailed(&'static str),
}

/// Where the entries come from. Stored in the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSource {
    pub kind: BreachListKind,
    pub source: String,
    /// When the collection started: the oldest entry is not older than this.
    pub collected_at: DateTime<Utc>,
    /// An entry is listed when it was seen in breaches at least this many times.
    pub threshold: u32,
    /// Collected parts of the public list, [`TOTAL_RANGES`] for a complete one.
    pub ranges: u32,
}

/// What an accepted file says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachFileInfo {
    pub kind: BreachListKind,
    pub source: String,
    pub collected_at: DateTime<Utc>,
    pub threshold: u32,
    pub entries: u64,
    pub file_bytes: u64,
    /// SHA-256 over everything before it, also the last 32 bytes of the file.
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KindField {
    Production,
    Test,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Header {
    kind: KindField,
    source: String,
    collected_at: DateTime<Utc>,
    threshold: u32,
    ranges: u32,
    pub(super) entries: u64,
    seed: u64,
    segment_length: u32,
    segment_count_length: u32,
    pub(super) fingerprints: u64,
}

impl Header {
    pub(super) fn new(
        source: &ListSource,
        entries: u64,
        filter: &Descriptor,
        fingerprints: u64,
    ) -> Self {
        Self {
            kind: match source.kind {
                BreachListKind::Production => KindField::Production,
                BreachListKind::Test => KindField::Test,
            },
            source: source.source.clone(),
            collected_at: source.collected_at,
            threshold: source.threshold,
            ranges: source.ranges,
            entries,
            seed: filter.seed,
            segment_length: filter.segment_length,
            segment_count_length: filter.segment_count_length,
            fingerprints,
        }
    }

    /// `xorf` indexes the fingerprints without a check of its own, so a filter that does not fit
    /// them would panic on some password. Such a header is refused here.
    pub(super) fn descriptor(&self) -> Result<Descriptor, BreachFileError> {
        let segment = u64::from(self.segment_length);
        let slots = u64::from(self.segment_count_length);
        let total = EXTRA_SEGMENTS
            .checked_mul(segment)
            .and_then(|extra| slots.checked_add(extra));
        if !self.segment_length.is_power_of_two()
            || slots == 0
            || !slots.is_multiple_of(segment)
            || total != Some(self.fingerprints)
            || self.fingerprints > MAX_FINGERPRINTS
        {
            return Err(BreachFileError::InvalidHeader(
                "the filter does not match the number of fingerprints".to_owned(),
            ));
        }
        Ok(Descriptor {
            seed: self.seed,
            segment_length: self.segment_length,
            segment_length_mask: self.segment_length - 1,
            segment_count_length: self.segment_count_length,
        })
    }

    pub(super) fn check_complete(&self) -> Result<(), BreachFileError> {
        if self.entries == 0 {
            return Err(BreachFileError::NoEntries);
        }
        if self.kind == KindField::Production && self.ranges != TOTAL_RANGES {
            return Err(BreachFileError::Incomplete {
                collected: self.ranges,
            });
        }
        Ok(())
    }

    pub(super) fn into_info(self, file_bytes: u64, sha256: String) -> BreachFileInfo {
        BreachFileInfo {
            kind: match self.kind {
                KindField::Production => BreachListKind::Production,
                KindField::Test => BreachListKind::Test,
            },
            source: self.source,
            collected_at: self.collected_at,
            threshold: self.threshold,
            entries: self.entries,
            file_bytes,
            sha256,
        }
    }
}
