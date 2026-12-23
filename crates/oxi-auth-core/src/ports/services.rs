//! Port for the services of an organization.

use std::collections::BTreeSet;
use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::access_keys::KeyActor;
use crate::access_key::{KeyRow, ServiceRow};
use crate::clock::Clock;
use crate::error::AuthResult;

/// The project chooses the id, so a repeated request does not make a second service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewService {
    pub id: Uuid,
    /// The name in tokens, `reports` for example: lowercase letters, digits, `.`, `_` and `-`.
    /// It is chosen once.
    pub client_id: String,
    /// For people, up to 100 characters.
    pub name: String,
    /// The APIs it may go to with a token, besides the module itself.
    pub audiences: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredService {
    pub row: ServiceRow,
    pub name: String,
}

/// Rust 2024 RPITIT port for services. A service can do nothing until it gets a role and a key.
///
/// Changes ask about `auth.services.manage` themselves, in their transaction.
#[dynosaur::dynosaur(pub DynServiceStore = dyn(box) ServiceStore)]
pub trait ServiceStore: Send + Sync {
    fn add_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service: NewService,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Switch the service on or off. Off means that its keys and tokens stop working at once; on
    /// again they work as before. `false` when it was so already.
    fn switch_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service_id: Uuid,
        on: bool,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// All services of the organization, those that are off included, in the order of their names.
    fn services_of(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<StoredService>>> + Send;

    /// By the number a key names.
    fn service_by_id(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<ServiceRow>>> + Send;

    /// The service, one of its keys, and the clock reading taken together under `rely_on_rights`.
    fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<Option<(ServiceRow, KeyRow, DateTime<Utc>)>>> + Send;

    /// By the name in a token.
    fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<ServiceRow>>> + Send;
}
