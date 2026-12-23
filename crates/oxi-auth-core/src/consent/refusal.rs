//! Why something was not recorded.

use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;

use crate::code::Code;

/// None of the reasons tells about other people, so all of them may be shown to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum Refusal {
    #[error("the document has no such version")]
    NoSuchVersion,
    #[error("the version has no text in this language")]
    NoSuchText,
    /// The page was open while a new version came into force. `current` is the one to show.
    #[error("the version no longer counts")]
    OutdatedVersion { current: i64 },
    /// The key belongs to a request with other content.
    #[error("the request key is already used")]
    RequestTaken,
    #[error("the representative may no longer decide")]
    RepresentationEnded,
    #[error("a person cannot be their own representative")]
    OwnRepresentative,
    #[error("a representative needs an account of their own")]
    RepresentativeWithoutAccount,
    /// The project does not let this consent be withdrawn now and says why.
    #[error("the consent cannot be withdrawn now: {reason}")]
    WithdrawalNotNow { reason: Code },
    /// Wrong secret, claimed already, or expired: from outside they look the same.
    #[error("there is no consent to claim")]
    NothingPending,
    #[error(
        "a consent waits for its account for 1 second to {} days",
        super::MAX_PENDING_DAYS
    )]
    PendingTerm,
    #[error(
        "more than {} documents wait for one account",
        super::MAX_PENDING_ENTRIES
    )]
    TooManyPending,
    /// The joined record holds a withdrawal from the future of this clock. An acceptance written now
    /// would count as the earlier one.
    #[error("the clock is behind the last withdrawal")]
    ClockBehind { until: DateTime<Utc> },
}

impl Refusal {
    /// Stable name for answers of the server.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoSuchVersion => "consent_no_such_version",
            Self::NoSuchText => "consent_no_such_text",
            Self::OutdatedVersion { .. } => "consent_outdated_version",
            Self::RequestTaken => "consent_request_taken",
            Self::RepresentationEnded => "consent_representation_ended",
            Self::OwnRepresentative => "consent_own_representative",
            Self::RepresentativeWithoutAccount => "consent_representative_without_account",
            Self::WithdrawalNotNow { .. } => "consent_withdrawal_not_now",
            Self::NothingPending => "consent_nothing_pending",
            Self::PendingTerm => "consent_pending_term",
            Self::TooManyPending => "consent_too_many_pending",
            Self::ClockBehind { .. } => "consent_clock_behind",
        }
    }
}
