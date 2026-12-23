//! Port for work handed to agents and receipts for its results.

use std::future::Future;

use uuid::Uuid;

use crate::delegation::{
    AcceptedState, Answered, Asker, Delegation, DelegationOrder, Receipt, ReceiptPage,
    ResultCommand, SubjectName,
};
use crate::error::AuthResult;

/// Rust 2024 RPITIT port for delegations and receipts.
///
/// Every method finds out itself what the asker may, at the place of the subject and by the clock
/// of the database. A refusal is [`AuthError::WorkRefused`](crate::AuthError::WorkRefused).
///
/// What stays with the project:
///
/// - It sends a retry as it was, the term included: another term is another order.
/// - It stores and checks a result before it asks for the receipt. The key of the state is how
///   everybody else finds the result.
/// - It never makes a key or the name of a subject from personal data.
#[dynosaur::dynosaur(pub DynDelegationStore = dyn(box) DelegationStore)]
pub trait DelegationStore: Send + Sync {
    /// Hand the subject to an agent and end the delegation before it. Needs `auth.work.delegate`.
    fn delegate(
        &self,
        tenant_id: Uuid,
        order: DelegationOrder,
    ) -> impl Future<Output = AuthResult<Answered<Delegation>>> + Send;

    /// Take a delegation back. The person who delegated and the agent itself need no permission,
    /// others need `auth.work.delegate`. A late one ends nothing newer.
    fn revoke_delegation(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        delegation_id: Uuid,
        generation: i64,
        by: Asker,
    ) -> impl Future<Output = AuthResult<Answered<()>>> + Send;

    /// Accept a result that starts from the last accepted state. `permission` is what the project
    /// calls bringing such a result.
    fn accept_result(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        permission: &str,
        command: ResultCommand,
        by: Asker,
    ) -> impl Future<Output = AuthResult<Answered<Receipt>>> + Send;

    /// May they work on the subject at this moment? For every call that is not a result: reading
    /// the case, for example.
    fn may_work(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        permission: &str,
        by: Asker,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// At most `limit` receipts after the state the reader has applied. Needs `auth.receipts.view`,
    /// and is not for agents: a delegation names the state to start from.
    fn receipts_after(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        applied: Option<AcceptedState>,
        limit: u16,
        reader: Asker,
    ) -> impl Future<Output = AuthResult<ReceiptPage>> + Send;
}
