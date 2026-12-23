//! Callers with a key instead of a token.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts, OptionalFromRequestParts};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::{Alarm, Caller, Door, KeyTextError, PresentedKey, check_key};
use oxi_auth_core::dpop::DpopMode;
use oxi_auth_core::ports::AccessKeyStore;
use oxi_auth_verify::bearer_token;
use uuid::Uuid;

use super::{OptionalPeerAddr, resolve_client_ip};
use crate::error::HttpAuthError;
use crate::rooms::{NetworkCheck, judged_by_failures};
use crate::state::AuthRouterState;

/// The mark of a request that came through the local operator door. Only `OperatorDoor::serve` makes
/// it: nothing a request says about itself can.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CameThroughTheDoor;

/// Whether the request entered through `OperatorDoor`.
pub(super) fn came_through_the_door(parts: &Parts) -> bool {
    parts.extensions.get::<CameThroughTheDoor>().is_some()
}

/// Who came with a key: `Authorization: Bearer oxi_agent_…`.
///
/// An agent may do nothing by itself. Its request names a delegation and a generation, and
/// [`oxi_auth_core::delegation`] decides with them.
///
/// Operator comes only through `OperatorDoor`.
///
/// `Option<KeyCaller>` is `None` when the request carries no key, for a route that takes a person
/// with a token too. A wrong key is a refusal in both cases, never `None`.
#[derive(Debug, Clone, Copy)]
pub struct KeyCaller(pub Caller);

impl<S> FromRequestParts<S> for KeyCaller
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let caller =
            <Self as OptionalFromRequestParts<S>>::from_request_parts(parts, state).await?;
        caller.ok_or_else(|| {
            HttpAuthError::unauthorized(
                "missing_credentials",
                "provide Authorization: Bearer <key>",
            )
        })
    }
}

impl<S> OptionalFromRequestParts<S> for KeyCaller
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        let state = Arc::<AuthRouterState>::from_ref(state);
        caller_by_key(&state, parts)
            .await
            .map(|found| found.map(Self))
    }
}

/// `None` when the request carries no key at all.
pub(super) async fn caller_by_key(
    state: &AuthRouterState,
    parts: &Parts,
) -> Result<Option<Caller>, HttpAuthError> {
    if state.dpop_mode != DpopMode::Disabled && is_single_dpop_authorization(&parts.headers) {
        return Ok(None);
    }
    let presented = match bearer_token(&parts.headers)?.map(PresentedKey::parse) {
        None | Some(Err(KeyTextError::NotAKey)) => return Ok(None),
        Some(presented) => presented,
    };
    let door = match parts.extensions.get::<CameThroughTheDoor>() {
        Some(CameThroughTheDoor) => Door::Operator,
        None => Door::Public,
    };
    let OptionalPeerAddr(peer) = OptionalPeerAddr::of(parts);
    let now = state.clock.now();
    let check = NetworkCheck {
        area: "access_key",
        client_ip: &resolve_client_ip(peer, &parts.headers, &state.trusted_proxies),
        tenant_id: None,
        route_template: "access_key",
        now,
    };
    let work = async {
        // A typing error or an invented key: the database is not asked.
        let presented = presented.map_err(|_| AuthError::KeyRefused)?;
        let stored = state.access_keys.find_key(&presented).await?;
        let admitted = check_key(&presented, stored.as_ref(), door, now).map_err(|refusal| {
            if let Some(Alarm::OperatorKeyOutside { .. }) = refusal.alarm() {
                tracing::error!(
                    name: "operator_key_outside",
                    target: "oxi_auth.security",
                    error_category = "auth",
                    "a key of Operator was shown at the ordinary address"
                );
            }
            AuthError::KeyRefused
        })?;
        match admitted.caller {
            Caller::Agent { organization, .. } | Caller::Service { organization, .. } => {
                state
                    .sites
                    .check_tenant(parts, organization)
                    .map_err(|err| match err {
                        AuthError::InvalidCredentials => AuthError::KeyRefused,
                        other => other,
                    })?;
            }
            // Only check_key can admit this caller, and only through the local socket.
            Caller::Operator { .. } => {}
        }
        if let (Some(used_at), Some(stored)) = (admitted.used_at, &stored) {
            state
                .access_keys
                .note_key_use(presented.purpose(), stored.row.id, used_at)
                .await?;
        }
        Ok(admitted.caller)
    };
    match door {
        Door::Public => judged_by_failures(state, check, work).await.map(Some),
        // Whoever stands here has a login on the server. Failures of the network do not lock us out.
        Door::Operator => work.await.map(Some),
    }
}

fn is_single_dpop_authorization(headers: &axum::http::HeaderMap) -> bool {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    first.to_str().is_ok_and(|raw| raw.starts_with("DPoP "))
}

/// Re-check Operator key liveness after reading a request body so a slow body cannot execute after
/// `operator-key revoke` or overlap expiry.
pub(crate) async fn ensure_operator_key_live(
    state: &AuthRouterState,
    key_id: Uuid,
) -> Result<(), HttpAuthError> {
    let now = state.clock.now();
    if !state.access_keys.operator_key_is_live(key_id, now).await? {
        return Err(HttpAuthError::from(AuthError::KeyRefused));
    }
    Ok(())
}
