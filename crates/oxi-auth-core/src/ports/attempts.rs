//! Port for counting attempts.

use std::future::Future;

use crate::error::AuthResult;
use crate::rate_limit::{CountKey, Limit, Taken};

/// Counters shared by all copies of the server.
///
/// The store reads the clock itself: copies of the server have clocks of their own. Counting never
/// joins a transaction of the project, because its rollback would give the attempts back.
#[dynosaur::dynosaur(pub DynAttemptStore = dyn(box) AttemptStore)]
pub trait AttemptStore: Send + Sync {
    /// Count one attempt, or refuse without counting. However many callers come at once, exactly
    /// `limit.max` are allowed.
    fn take(
        &self,
        key: CountKey<'_>,
        limit: Limit,
    ) -> impl Future<Output = AuthResult<Taken>> + Send;

    /// What [`take`](Self::take) would answer now. `Allowed` carries the count so far.
    fn peek(
        &self,
        key: CountKey<'_>,
        limit: Limit,
    ) -> impl Future<Output = AuthResult<Taken>> + Send;

    /// Undo one [`take`](Self::take). Does nothing when the count has already started again.
    fn give_back(&self, key: CountKey<'_>) -> impl Future<Output = AuthResult<()>> + Send;

    /// Start the count again.
    fn clear(&self, key: CountKey<'_>) -> impl Future<Output = AuthResult<()>> + Send;
}
