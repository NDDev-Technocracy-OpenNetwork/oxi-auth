//! Port for the audit log of an organization.

use std::future::Future;

use uuid::Uuid;

use crate::audit::{AuditEntry, AuditQuery, AuditRecord};
use crate::error::AuthResult;

/// The append-only audit log.
#[dynosaur::dynosaur(pub DynAuditStore = dyn(box) AuditStore)]
pub trait AuditStore: Send + Sync {
    /// Write an entry in a transaction of its own. A change of data writes its entry in the same
    /// transaction instead, so that neither exists without the other.
    fn record(&self, entry: AuditEntry) -> impl Future<Output = AuthResult<()>> + Send;

    /// Hand over a refusal and go on at once. It is written a moment later, or counted as skipped
    /// when too many are waiting. A refusal must not wait for the database: its caller may hold
    /// the only connection there is.
    fn record_refusal(&self, entry: AuditEntry);

    /// The newest entries first. Checks nothing about the reader: that is the room's part.
    fn read_audit(
        &self,
        tenant_id: Uuid,
        query: AuditQuery,
    ) -> impl Future<Output = AuthResult<Vec<AuditRecord>>> + Send;
}
