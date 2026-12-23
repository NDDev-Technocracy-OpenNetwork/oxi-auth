//! DTOs for starting a sign-in with a name the project has given to a person.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::mail::Language;

/// Start a sign-in by a name of the project, such as the number of a member card.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct OwnNameStartRequest {
    pub tenant_id: Uuid,
    /// What the person typed, for example the number of a card.
    pub name: String,
    /// Language of the letter, for example `kk` or `ru-KZ`. The project decides when it is absent.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(type = "string", optional)]
    pub language: Option<Language>,
}

impl fmt::Debug for OwnNameStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnNameStartRequest")
            .field("tenant_id", &self.tenant_id)
            .field("name", &"[REDACTED]")
            .field("language", &self.language)
            .finish()
    }
}

/// Answer to `POST /v1/auth/own/{way}/start`.
///
/// The client hands `challenge_id` and the code from the letter to `POST /v1/auth/login/code`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct OwnNameStartResponse {
    pub challenge_id: String,
    pub expires_in_secs: u64,
    /// Where the letter went, without its middle (such as `a***@***.org`). Present only when the
    /// project enables [`shows_masked_email`](crate::people::PeopleRules::shows_masked_email).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub masked_email: Option<String>,
}

impl fmt::Debug for OwnNameStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnNameStartResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .field("has_masked_email", &self.masked_email.is_some())
            .finish()
    }
}
