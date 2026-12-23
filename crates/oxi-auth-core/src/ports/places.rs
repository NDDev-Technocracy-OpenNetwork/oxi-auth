//! Port for organizations and the places inside them.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::ByServer;
use crate::error::{AuthError, AuthResult};
use crate::rights::PlaceRow;
use crate::text::{MAX_PLACE_KIND_CHARS, MAX_PLACE_NAME_CHARS, check_single_line};

/// An organization to be created: the root of a tree of places.
#[derive(Debug, Clone)]
pub struct NewOrganization {
    pub tenant_id: Uuid,
    /// What the project calls it, for example `library`.
    pub kind: String,
    pub name: String,
    pub allow_self_signup: bool,
}

impl NewOrganization {
    /// Validate id, kind, and name, returning trimmed `(kind, name)`.
    pub fn validate(&self) -> AuthResult<(&str, &str)> {
        if self.tenant_id.is_nil() {
            return Err(AuthError::InvalidConfig(
                "organization id must not be nil".to_owned(),
            ));
        }
        let kind = check_single_line(&self.kind, "organization kind", MAX_PLACE_KIND_CHARS)?;
        let name = check_single_line(&self.name, "organization name", MAX_PLACE_NAME_CHARS)?;
        Ok((kind, name))
    }
}

/// A place below the root, as the project describes it. The project chooses the id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceSpec {
    pub id: Uuid,
    pub parent_id: Uuid,
    pub kind: String,
    pub name: String,
}

impl PlaceSpec {
    /// Validate ids, kind, and name, returning trimmed `(kind, name)`.
    pub fn validate(&self) -> AuthResult<(&str, &str)> {
        if self.id.is_nil() || self.parent_id.is_nil() {
            return Err(AuthError::InvalidConfig(
                "place id and parent_id must not be nil".to_owned(),
            ));
        }
        let kind = check_single_line(&self.kind, "place kind", MAX_PLACE_KIND_CHARS)?;
        let name = check_single_line(&self.name, "place name", MAX_PLACE_NAME_CHARS)?;
        Ok((kind, name))
    }
}

/// Rules of one organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPolicy {
    pub tenant_id: Uuid,
    /// A person without an invitation may join.
    pub allow_self_signup: bool,
    /// Somebody of the organization confirms every new password after a recovery.
    pub recovery_needs_confirmation: bool,
    /// Grows when roles or places change.
    pub version: u64,
}

/// A place as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPlace {
    pub row: PlaceRow,
    pub kind: String,
    pub name: String,
}

/// Rust 2024 RPITIT port for organizations and places.
#[dynosaur::dynosaur(pub DynPlaceStore = dyn(box) PlaceStore)]
pub trait PlaceStore: Send + Sync {
    fn organization_exists(&self, tenant_id: Uuid)
    -> impl Future<Output = AuthResult<bool>> + Send;

    fn policy_of(&self, tenant_id: Uuid) -> impl Future<Output = AuthResult<TenantPolicy>> + Send;

    fn set_self_signup(
        &self,
        tenant_id: Uuid,
        allowed: bool,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn create_organization(
        &self,
        organization: NewOrganization,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Bring the places to this description. A place comes after the one above it. It can be
    /// repeated: places that are not named stay as they are.
    fn put_places(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        places: Vec<PlaceSpec>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Put a place under another one, with everything below it.
    fn move_place(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        place_id: Uuid,
        under: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Stop work at a place and everywhere below it.
    fn suspend_place(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        place_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn resume_place(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        place_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// The place with everything above it, the root first. `None` for a place that is not here.
    fn path_of(
        &self,
        tenant_id: Uuid,
        place_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<Vec<Uuid>>>> + Send;

    /// The whole tree, the root first.
    fn places_of(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<StoredPlace>>> + Send;
}
