//! DTOs for exchanging an older system's session token.

use std::fmt;

use serde::Deserialize;
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::client::ClientKind;

/// Request DTO for `POST /v1/auth/sessions/exchange` (manual `Debug` redacts `older_token`).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct ExchangeSessionRequest {
    pub tenant_id: Uuid,
    /// Raw token from the older system. Never logged or stored directly.
    pub older_token: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub client_id: Option<String>,
    /// An application gets the refresh token in the answer. A browser gets a cookie.
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub issue_id_token: bool,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub nonce: Option<String>,
}

impl fmt::Debug for ExchangeSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeSessionRequest")
            .field("tenant_id", &self.tenant_id)
            .field("older_token", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field("client", &self.client)
            .field("issue_id_token", &self.issue_id_token)
            .finish()
    }
}
