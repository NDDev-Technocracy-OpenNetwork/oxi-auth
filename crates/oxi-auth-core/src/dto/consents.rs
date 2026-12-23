//! DTOs of consents.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

/// Accept one document. Several documents on one screen are several requests.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct AcceptConsentRequest {
    /// Made when the screen is shown. A retry carries the same one.
    pub request: Uuid,
    pub code: String,
    /// A document of the organization of the session, not of the whole project.
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub of_organization: bool,
    /// Number of the version that was shown.
    pub version: i64,
    pub language: String,
    /// How it was accepted, a code of the project: `checkbox_web`.
    pub method: String,
    /// The person the caller decides for. Not set for oneself.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub person: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct WithdrawConsentRequest {
    pub request: Uuid,
    pub code: String,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub of_organization: bool,
    pub method: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub person: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct WithdrawConsentResponse {
    /// `false` when there was no consent to take back.
    pub withdrawn: bool,
    /// The project cannot serve the person without this consent.
    pub mandatory: bool,
}

/// Accept a document before there is an account.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct EarlyConsentRequest {
    pub tenant_id: Uuid,
    /// From the answer to the first acceptance of this registration.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub secret: Option<String>,
    pub request: Uuid,
    pub code: String,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub of_organization: bool,
    pub version: i64,
    pub language: String,
    pub method: String,
}

impl fmt::Debug for EarlyConsentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlyConsentRequest")
            .field("code", &self.code)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Keep the secret in the state of the registration form and not in a cookie: the next person at
/// this computer must not get the consents.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct EarlyConsentResponse {
    pub secret: String,
}

impl fmt::Debug for EarlyConsentResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EarlyConsentResponse(..)")
    }
}

#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct ClaimConsentsRequest {
    pub secret: String,
}

impl fmt::Debug for ClaimConsentsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimConsentsRequest(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ClaimConsentsResponse {
    pub claimed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ConsentText {
    pub language: String,
    /// SHA-256 of the text, base64url. Check it before the text is shown.
    pub digest: String,
    pub link: String,
}

/// Whose word is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ConsentFrom {
    Person,
    Representative,
    Anyone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ConsentReason {
    NeverAccepted,
    Withdrawn,
    NewVersion,
    Ended,
    OtherSpeaker,
}

/// A document to show and accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ConsentAsk {
    pub code: String,
    pub of_organization: bool,
    pub version: i64,
    /// Name of the version, for people.
    pub label: String,
    pub texts: Vec<ConsentText>,
    pub from: ConsentFrom,
    pub reason: ConsentReason,
}

/// What a person still has to accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ConsentsDueResponse {
    /// Nothing mandatory is missing.
    pub complete: bool,
    pub mandatory: Vec<ConsentAsk>,
    pub optional: Vec<ConsentAsk>,
}

/// One thing the person has said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ConsentEntry {
    pub code: String,
    pub of_organization: bool,
    pub at: DateTime<Utc>,
    pub method: String,
    /// Why somebody else could speak for the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    /// Not set when the consent was taken back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<AcceptedText>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AcceptedText {
    pub label: String,
    pub language: String,
    pub digest: String,
    pub link: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lasts_until: Option<DateTime<Utc>>,
}

/// Everything the person has said about documents, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ConsentHistoryResponse {
    pub entries: Vec<ConsentEntry>,
}
