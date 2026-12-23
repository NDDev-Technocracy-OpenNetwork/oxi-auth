//! Ports for events of the module: where they wait, and the project that takes them.

use std::future::Future;

use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::error::AuthResult;

/// An event as it was written, in the transaction of the change it tells about.
///
/// The body is not decoded: an event of a newer release is delivered by an older one as it is.
#[derive(Debug, Clone, PartialEq)]
pub struct OutgoingEvent {
    /// Repeats share it, and the project throws them away by it.
    pub id: Uuid,
    /// `None` when the event is about a person and not about an organization.
    pub tenant_id: Option<Uuid>,
    pub event: String,
    pub body: serde_json::Value,
    pub at: DateTime<Utc>,
}

/// The project could not take the event now. It is offered again later.
///
/// The reason goes to the technical journal, so it is a fixed word and never a text with data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the project did not take the event: {0}")]
pub struct NotTaken(pub &'static str);

/// Where the project receives events of the module.
///
/// - An event may come twice: throw the repeat away by its `id`, in the transaction that carries
///   the event out.
/// - Events about one subject come in their order. The next event is not offered until this one is
///   taken, so return `Ok` for an event the project has no use for, an unknown one included.
/// - An answer that takes longer than 30 seconds counts as a refusal.
#[dynosaur::dynosaur(pub DynEventSink = dyn(box) EventSink)]
pub trait EventSink: Send + Sync {
    fn take(&self, event: &OutgoingEvent) -> impl Future<Output = Result<(), NotTaken>> + Send;
}

/// For a project that has no use for events. They are removed like delivered ones.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventsNotNeeded;

impl EventSink for EventsNotNeeded {
    async fn take(&self, _: &OutgoingEvent) -> Result<(), NotTaken> {
        Ok(())
    }
}

/// How much waits to be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backlog {
    pub waiting: u64,
    pub oldest: Option<DateTime<Utc>>,
}

/// Rust 2024 RPITIT port for outgoing events. An event may be delivered twice and out of order.
#[dynosaur::dynosaur(pub DynOutboxStore = dyn(box) OutboxStore)]
pub trait OutboxStore: Send + Sync {
    /// The oldest events that are not delivered yet.
    fn waiting_events(
        &self,
        limit: u16,
    ) -> impl Future<Output = AuthResult<Vec<OutgoingEvent>>> + Send;

    fn backlog(&self) -> impl Future<Output = AuthResult<Backlog>> + Send;

    /// The project has taken these events.
    fn events_delivered(
        &self,
        ids: Vec<Uuid>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Remove events delivered before this moment. Returns how many.
    fn forget_events(
        &self,
        delivered_before: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<u64>> + Send;
}
