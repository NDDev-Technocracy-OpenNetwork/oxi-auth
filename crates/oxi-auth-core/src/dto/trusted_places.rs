//! DTOs for trusted networks, revocable trusted computers, and member restrictions.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::sign_in::TrustedPlaceRule;

/// Response for `GET /v1/auth/trusted-places`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct TrustedPlacesResponse {
    pub rule: TrustedPlaceRule,
    pub project_networks: Vec<String>,
    pub networks: Vec<TrustedNetworkResponse>,
    pub computers: Vec<TrustedComputerResponse>,
}

/// Active trusted network entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct TrustedNetworkResponse {
    pub id: Uuid,
    pub cidr: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
}

/// Request to add a trusted CIDR network: `POST /v1/auth/trusted-places/networks`.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct AddTrustedNetworkRequest {
    pub cidr: String,
    #[serde(default)]
    #[ts(as = "Option<String>", optional)]
    pub label: String,
}

/// Active trusted computer metadata (never exposes `token_hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct TrustedComputerResponse {
    pub id: Uuid,
    pub label: String,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Request to register a revocable trusted computer: `POST /v1/auth/trusted-places/computers`.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct RegisterTrustedComputerRequest {
    pub label: String,
}

/// One-time response returning the freshly issued trusted computer token (redacted in `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct TrustedComputerIssuedResponse {
    pub id: Uuid,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub token: String,
}

impl fmt::Debug for TrustedComputerIssuedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedComputerIssuedResponse")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("created_at", &self.created_at)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Request to toggle `only_from_trusted` on a membership:
/// `POST /v1/auth/trusted-places/members/{person_id}`.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct SetOnlyFromTrustedRequest {
    pub only_from_trusted: bool,
}
