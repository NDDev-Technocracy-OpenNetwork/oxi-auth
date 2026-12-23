//! Port for everything that works once: codes, unfinished steps, replay guards.

use std::future::Future;

use chrono::{DateTime, Utc};

use crate::audit::AuditEntry;
use crate::error::AuthResult;
use crate::one_time::{
    CodeChannel, CodeOwner, CodePurpose, OneTimeCode, OneTimeValue, ReplayGuard,
};

/// State that must never come back once it is used. It has a single home, PostgreSQL: a second
/// store would not know what the first one has already accepted.
///
/// Ids reach the store as hashes, so whoever reads the store cannot use what is in it. Use the
/// typed functions of [`crate::one_time`] instead of these methods.
#[dynosaur::dynosaur(pub DynOneTimeStore = dyn(box) OneTimeStore)]
pub trait OneTimeStore: Send + Sync {
    fn put_value(
        &self,
        value: OneTimeValue,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Store or update an unfinished step of the same kind, id, and organization.
    fn upsert_value(
        &self,
        value: OneTimeValue,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Atomically replace an unexpired value of the same `kind`, `id_hash`, and `tenant_id`
    /// only when its stored payload equals `expected_payload`.
    ///
    /// Returns `Ok(true)` if the matching unexpired row was updated, or `Ok(false)` if the row
    /// was missing, expired, belonged to another organization, or held a different payload.
    fn compare_and_swap_value(
        &self,
        expected_payload: &serde_json::Value,
        replacement: OneTimeValue,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Read without using it up.
    fn read_value(
        &self,
        kind: &str,
        id_hash: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<serde_json::Value>>> + Send;

    /// Read and remove. Of any number of callers at once exactly one gets the value.
    fn take_value(
        &self,
        kind: &str,
        id_hash: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<serde_json::Value>>> + Send;

    /// Remove a value whether live or expired, succeeding cleanly when absent.
    fn delete_value(
        &self,
        kind: &str,
        id_hash: &str,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn put_code(
        &self,
        code: OneTimeCode,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Store a one-time code and its audit entry in one atomic transaction.
    fn put_code_with_audit(
        &self,
        code: OneTimeCode,
        audit: AuditEntry,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Inspect a live code's ownership metadata without consuming an attempt.
    ///
    /// Returns `Ok(None)` when the code does not exist, has expired, has no attempts left, or has
    /// a different channel or purpose.
    fn peek_code_owner(
        &self,
        _id_hash: &str,
        _channel: CodeChannel,
        _purpose: CodePurpose,
        _now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<CodeOwner>>> + Send {
        async { Ok(None) }
    }

    /// Use up one attempt and return the code to compare with. `None` when the code does not exist,
    /// has expired, has no attempts left, or was asked for another purpose or channel. The last case
    /// does not use up an attempt.
    fn try_code(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<OneTimeCode>>> + Send;

    /// Remove a code that has matched. `false` when another request was first.
    fn spend_code(&self, id_hash: &str) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Remember a value for `ttl_secs`. `false` when it is remembered already.
    fn use_once(
        &self,
        guard: ReplayGuard,
        digest: &str,
        ttl_secs: u32,
    ) -> impl Future<Output = AuthResult<bool>> + Send;
}
