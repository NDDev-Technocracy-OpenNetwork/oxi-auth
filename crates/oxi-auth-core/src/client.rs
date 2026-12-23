//! What kind of client started a sign-in, and where it keeps its refresh token.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

/// Named once, in the first request of a sign-in. It is kept in the single-use record of that
/// sign-in, and no later step names it again.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema, TS,
)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// The refresh token goes into a cookie that scripts cannot read.
    #[default]
    Browser,
    /// The refresh token is in the answer, and the application keeps it in the storage of the
    /// device. A request that comes from a browser is refused.
    App,
}

impl ClientKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::App => "app",
        }
    }
}
