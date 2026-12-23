//! DTOs for health and readiness probes and the shared error envelope.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

/// Standard `/healthz` liveness response DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub timestamp: DateTime<Utc>,
}

/// Standard `/readyz` readiness response DTO (truthfully checks PG, migrations, active signer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ReadyResponse {
    pub status: String,
    pub checks: BTreeMap<String, String>,
    pub timestamp: DateTime<Utc>,
}

/// Standardized error response envelope returned by HTTP handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ErrorResponse {
    pub error: String,
    pub message: String,
}
