//! HTTP handlers, one file per room. Each room owns its routes.

use std::sync::Arc;

use axum::Router;

use crate::state::AuthRouterState;

pub(crate) mod audit;
pub(crate) mod consents;
pub(crate) mod contacts;
pub(crate) mod erasure;
pub(crate) mod external;
pub(crate) mod invitations;
pub(crate) mod keys;
pub(crate) mod mail;
pub(crate) mod members;
pub(crate) mod merges;
pub(crate) mod older_sessions;
pub(crate) mod own_names;
pub(crate) mod passkeys;
pub(crate) mod phone;
pub(crate) mod recovery;
pub(crate) mod rights;
pub(crate) mod roles;
pub(crate) mod screen_pins;
pub(crate) mod second_factor;
pub(crate) mod services;
pub(crate) mod sessions;
pub(crate) mod shared;
pub(crate) mod sign_in;
pub(crate) mod sign_in_methods;
pub(crate) mod system;
pub(crate) mod trusted_places;
pub(crate) mod work;

pub use recovery::start_replacement;
pub use rights::check_can;
pub(crate) use shared::limits::{NetworkCheck, judged_by_failures};
pub(crate) use system::{health_routes, is_key_set};

/// Public JWKS endpoints, mounted outside multi-site `Host` enforcement.
pub(crate) fn key_set_routes() -> Router<Arc<AuthRouterState>> {
    system::routes()
}

/// Every `/v1/auth/*` route across all rooms, without JWKS or shared layers.
pub(crate) fn v1_auth_routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .merge(sign_in::routes())
        .merge(sign_in_methods::routes())
        .merge(second_factor::routes())
        .merge(sessions::routes())
        .merge(older_sessions::routes())
        .merge(passkeys::routes())
        .merge(external::routes())
        .merge(mail::routes())
        .merge(invitations::routes())
        .merge(members::routes())
        .merge(own_names::routes())
        .merge(phone::routes())
        .merge(recovery::routes())
        .merge(contacts::routes())
        .merge(screen_pins::routes())
        .merge(trusted_places::routes())
        .merge(merges::routes())
        .merge(rights::routes())
        .merge(roles::routes())
        .merge(services::routes())
        .merge(keys::routes())
        .merge(work::routes())
        .merge(audit::routes())
        .merge(consents::routes())
        .merge(erasure::routes())
}

/// JWKS and every `/v1/auth/*` route, without the shared layers.
#[cfg(test)]
pub(crate) fn auth_routes() -> Router<Arc<AuthRouterState>> {
    v1_auth_routes().merge(key_set_routes())
}
