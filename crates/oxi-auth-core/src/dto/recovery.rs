//! DTOs for getting an account back and for the addresses of the signed-in person.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::contact::ContactKind;

/// A new password in exchange for the token a right code has given.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct RecoveryPasswordRequest {
    pub recovery_token: String,
    pub new_password: String,
    /// Remove contacts, external accounts, passkeys, and TOTP added after the recovery address
    /// and within the last 7 days.
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub remove_recent: bool,
}

impl fmt::Debug for RecoveryPasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPasswordRequest([REDACTED])")
    }
}

/// An address the signed-in person wants to add. A phone number is changed by an employee: there
/// is no way to prove one yet.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct AddContactRequest {
    pub email: String,
}

impl fmt::Debug for AddContactRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AddContactRequest([REDACTED])")
    }
}

/// An address or phone number of the signed-in person.
#[derive(Clone, Serialize, ToSchema, TS)]
pub struct ContactResponse {
    pub id: Uuid,
    #[schema(value_type = String)]
    #[ts(type = "\"email\" | \"phone\"")]
    pub kind: ContactKind,
    /// As the person has typed it, or without its middle, see `in_full`.
    pub value: String,
    /// `false` when the person has not signed in recently: then `value` is only a hint, such as
    /// `a***@***.example`.
    pub in_full: bool,
    /// Only a proved one signs in.
    pub proved: bool,
    /// Letters go here.
    pub primary: bool,
    /// When this address will be removed automatically, if waiting out the 7-day grace period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub leaves_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for ContactResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactResponse")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("proved", &self.proved)
            .field("primary", &self.primary)
            .field("leaves_at", &self.leaves_at)
            .finish_non_exhaustive()
    }
}

/// Returned with `202 Accepted` when removing an entrance is deferred for the 7-day grace period.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct RemovalScheduledResponse {
    pub leaves_at: DateTime<Utc>,
}
