//! DTOs of the PIN that unlocks a screen.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct SetScreenPinRequest {
    pub pin: String,
}

impl fmt::Debug for SetScreenPinRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SetScreenPinRequest([REDACTED])")
    }
}

#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct UnlockScreenRequest {
    pub pin: String,
}

impl fmt::Debug for UnlockScreenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockScreenRequest([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ScreenPinResponse {
    /// The person has a PIN, so their screen can be locked.
    pub is_set: bool,
    /// Digits a new PIN has.
    pub digits: u8,
}
