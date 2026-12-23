//! Port for PINs that unlock a screen.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::screen_pin::StoredPin;

/// Rust 2024 RPITIT port for PINs. Only [`ScreenPins`](crate::screen_pin::ScreenPins) calls it.
#[dynosaur::dynosaur(pub DynScreenPinStore = dyn(box) ScreenPinStore)]
pub trait ScreenPinStore: Send + Sync {
    /// The PIN of a person who may sign in. `None` for everybody else too.
    fn find_pin(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<StoredPin>>> + Send;

    /// Set or replace the PIN. The version grows and never comes back, also after a removal.
    fn set_pin(
        &self,
        person_id: Uuid,
        hash: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// `false` when there was none.
    fn remove_pin(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;
}
