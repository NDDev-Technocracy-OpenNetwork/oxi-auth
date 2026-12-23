//! Port for organization trusted networks, revocable trusted computers, and member restrictions.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::sign_in::{Network, TrustedComputerRecord, TrustedNetworkRecord};

/// Storage for trusted networks, revocable trusted computers, and `membership.only_from_trusted`.
#[dynosaur::dynosaur(pub DynTrustedPlaceStore = dyn(box) TrustedPlaceStore)]
pub trait TrustedPlaceStore: Send + Sync {
    /// Active (non-revoked) trusted networks configured for this organization.
    fn list_active_networks(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<TrustedNetworkRecord>>> + Send;

    /// Add an active trusted CIDR network to an organization.
    fn add_network(
        &self,
        tenant_id: Uuid,
        network: Network,
        label: String,
        actor: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<TrustedNetworkRecord>> + Send;

    /// Revoke a trusted network of an organization. Returns `true` if an active row was revoked.
    fn revoke_network(
        &self,
        tenant_id: Uuid,
        network_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Active (non-revoked) trusted computers of an organization (never returns `token_hash`).
    fn list_active_computers(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<TrustedComputerRecord>>> + Send;

    /// Register a new revocable trusted computer, storing only its keyed token hash.
    fn register_computer(
        &self,
        tenant_id: Uuid,
        label: String,
        token_hash: String,
        actor: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<TrustedComputerRecord>> + Send;

    /// Revoke a trusted computer so it stops working immediately on sign-in and refresh.
    fn revoke_computer(
        &self,
        tenant_id: Uuid,
        computer_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Verify whether `token_hash` matches an active (non-revoked) trusted computer of `tenant_id`
    /// and record `last_used_at = now`.
    fn is_trusted_computer(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Look up the active trusted computer ID matching `token_hash` without modifying it.
    fn find_trusted_computer_id(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AuthResult<Option<Uuid>>> + Send;

    /// Set whether this member may sign in and refresh only from a trusted place.
    fn set_member_only_from_trusted(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        only_from_trusted: bool,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}
