//! Verified callers of every kind.

use std::fmt;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use oxi_auth_core::access_key::{Caller, HolderStatus};
use oxi_auth_core::claims::SERVICE_SUBJECT_PREFIX;
use oxi_auth_core::dpop::DpopMode;
use oxi_auth_core::ports::{PlaceStore, ServiceStore, SessionStore};
use oxi_auth_core::principal::{
    InteractiveUser, OperatorPrincipal, Principal, PrincipalKind, ServicePrincipal,
};
use oxi_auth_core::secret::ct_eq_str;
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_verify::bearer_token;
use oxi_auth_verify_core::PrincipalKind as TokenKind;
use uuid::Uuid;

use super::TENANT_HEADER;
use super::key::{caller_by_key, came_through_the_door, ensure_operator_key_live};
use crate::error::HttpAuthError;
use crate::rooms::shared::dpop::verify_dpop_for_resource;
use crate::state::AuthRouterState;
use crate::verifier::refused;

/// Stateful verified caller principal with strict authority separation of people and services.
///
/// Rejects ID tokens as Bearer credentials and checks the session, the person, and the membership in
/// PostgreSQL. Manual `Debug` prints only `kind`, `auth_method`, and `locked` without PII or IDs.
#[derive(Clone)]
pub struct AuthPrincipal {
    pub principal: Principal,
    pub auth_method: String,
    /// `iat` of a verified service JWT so handlers can re-check `takes_token` after reading a body.
    pub(crate) service_token_iat: Option<i64>,
    /// `service_client.id` when authenticated by a service access key.
    pub(crate) service_id: Option<Uuid>,
    /// `access_key.id` when authenticated by a service access key so handlers can re-check
    /// liveness and holder status after reading a body.
    pub(crate) service_key_id: Option<Uuid>,
}

impl fmt::Debug for AuthPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthPrincipal")
            .field("kind", &self.kind())
            .field("auth_method", &self.auth_method)
            .field("locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

impl AuthPrincipal {
    /// Wrap an already-verified [`Principal`] for direct embedded calls to
    /// [`check_can`](crate::check_can) or [`require_access`](crate::require_access).
    ///
    /// HTTP handlers should always pass the extracted [`AuthPrincipal`] directly so service JWT
    /// and access-key liveness metadata is preserved across request body reads.
    #[must_use]
    pub fn from_principal(principal: Principal) -> Self {
        let auth_method = match &principal {
            Principal::Interactive(_) => "ed25519_at_jwt",
            Principal::Service(_) => "service_principal",
            Principal::Operator(_) => "operator_key",
        };
        Self {
            principal,
            auth_method: auth_method.to_owned(),
            service_token_iat: None,
            service_id: None,
            service_key_id: None,
        }
    }

    #[must_use]
    pub fn from_interactive(user: InteractiveUser) -> Self {
        Self::from_principal(Principal::Interactive(user))
    }

    /// Re-check service JWT (`takes_token`), service access key (`service_with_key`), and Operator
    /// key (`operator_key_is_live`) status in PostgreSQL so credentials revoked after extractor
    /// verification (e.g. during a slow request body) cannot succeed.
    pub(crate) async fn ensure_live(&self, state: &AuthRouterState) -> Result<(), HttpAuthError> {
        match &self.principal {
            Principal::Interactive(_) => Ok(()),
            Principal::Service(service) => {
                if let (Some(service_id), Some(key_id)) = (self.service_id, self.service_key_id) {
                    let found = state
                        .services
                        .service_with_key(
                            service.tenant_id,
                            service_id,
                            key_id,
                            state.clock.as_ref(),
                        )
                        .await?;
                    let live = found.is_some_and(|(row, key, now)| {
                        row.status == HolderStatus::Active && key.is_live(now)
                    });
                    if !live {
                        return Err(HttpAuthError::from(AuthError::KeyRefused));
                    }
                } else if let Some(iat) = self.service_token_iat {
                    let now = state.clock.now();
                    let live = state
                        .services
                        .service_by_client_id(service.tenant_id, &service.client_id, now)
                        .await?
                        .is_some_and(|row| row.takes_token(iat));
                    if !live {
                        return Err(HttpAuthError::from(AuthError::SessionRevoked));
                    }
                }
                Ok(())
            }
            Principal::Operator(oxi) => ensure_operator_key_live(state, oxi.key_id).await,
        }
    }

    pub fn tenant_id(&self) -> Uuid {
        self.principal.tenant_id()
    }

    pub fn kind(&self) -> PrincipalKind {
        self.principal.kind()
    }

    pub fn interactive(&self) -> AuthResult<&InteractiveUser> {
        self.principal.as_interactive()
    }

    pub(crate) async fn from_verified_key(
        state: &AuthRouterState,
        parts: &Parts,
        caller: Caller,
    ) -> Result<Self, HttpAuthError> {
        by_key(state, parts, caller).await
    }

    pub(crate) fn is_locked(&self) -> bool {
        matches!(&self.principal, Principal::Interactive(user) if user.locked)
    }

    async fn verify_request_token(
        parts: &Parts,
        token: &str,
        scheme_is_dpop: bool,
        auth_state: &AuthRouterState,
    ) -> Result<Self, HttpAuthError> {
        let now = auth_state.clock.now();
        let (claims, cnf) = auth_state
            .jwt
            .verify_access_token_with_cnf(token, now)
            .map_err(refused)?;
        verify_dpop_for_resource(auth_state, parts, token, scheme_is_dpop, cnf.as_ref(), now)
            .await?;
        let caller = Self::finish_verified_claims(claims, auth_state, now).await?;
        auth_state.sites.check_tenant(parts, caller.tenant_id())?;
        Ok(caller)
    }

    /// Complete stateful PostgreSQL session/service validation for already-verified JWT claims.
    pub(crate) async fn finish_verified_claims(
        claims: oxi_auth_verify_core::AccessToken,
        auth_state: &AuthRouterState,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, HttpAuthError> {
        let auth_method = "ed25519_at_jwt".to_owned();

        let tenant_id = Uuid::parse_str(&claims.tenant_id).map_err(|_| {
            HttpAuthError::from(AuthError::InvalidClaims(
                "invalid tenant_id UUID".to_owned(),
            ))
        })?;

        match claims.principal_kind {
            TokenKind::Service => {
                let service = auth_state
                    .services
                    .service_by_client_id(tenant_id, &claims.client_id, now)
                    .await
                    .map_err(HttpAuthError::from)?;
                // Switched off, or got with a key that has been revoked since then.
                if !service.is_some_and(|service| service.takes_token(claims.iat)) {
                    return Err(HttpAuthError::from(AuthError::SessionRevoked));
                }
                Ok(Self {
                    principal: Principal::Service(ServicePrincipal {
                        client_id: claims.client_id,
                        sub: claims.sub,
                        tenant_id,
                        audience: claims.aud,
                    }),
                    auth_method,
                    service_token_iat: Some(claims.iat),
                    service_id: None,
                    service_key_id: None,
                })
            }
            TokenKind::Interactive => {
                let invalid = || HttpAuthError::from(AuthError::InvalidSession);
                let session_id = claims.sid.as_deref().and_then(|sid| sid.parse().ok());
                let session = auth_state
                    .sessions
                    .check_session(tenant_id, session_id.ok_or_else(invalid)?, now)
                    .await
                    .map_err(HttpAuthError::from)?
                    .ok_or_else(invalid)?;
                if session.person_id.to_string() != claims.sub {
                    return Err(invalid());
                }
                if let Some(bound_jkt) = session.dpop_jkt.as_deref() {
                    let matches = claims
                        .cnf_jkt
                        .as_deref()
                        .is_some_and(|presented| ct_eq_str(bound_jkt, presented));
                    if !matches {
                        return Err(AuthError::InvalidDpopProof.into());
                    }
                }

                Ok(Self {
                    principal: Principal::Interactive(InteractiveUser {
                        person_id: session.person_id,
                        tenant_id,
                        membership_id: session.membership_id,
                        place_id: session.place_id,
                        sid: session.id.to_string(),
                        client_id: claims.client_id,
                        auth_time: session.authenticated_at,
                        confirmed_at: session.confirmed_at,
                        amr: session.methods,
                        membership_ver: session.membership_version,
                        active: true,
                        locked: session.locked_at.is_some(),
                    }),
                    auth_method,
                    service_token_iat: None,
                    service_id: None,
                    service_key_id: None,
                })
            }
        }
    }

    /// Read and verify caller credentials for both [`AuthPrincipal`] and [`EvenLockedPrincipal`].
    ///
    /// Precedence:
    /// 1. Access key (`service` / `oxi` / `agent`) in `Authorization`.
    /// 2. `Authorization: Bearer <token>` or (when DPoP is enabled) `Authorization: DPoP <token>`.
    ///    When an `Authorization` header is present, it takes strict priority and never falls back
    ///    silently to a browser cookie on malformed or invalid header credentials.
    /// 3. Configured `__Host-` `access_token_cookie` (`Cookie` header) ONLY when `Authorization` is
    ///    absent and the request did not arrive over `OperatorDoor`. Cookie transport is strictly
    ///    Bearer (`scheme_is_dpop = false`), so any DPoP-bound token (`cnf.jkt`) or DPoP-bound
    ///    session presented in a cookie fails closed with `401 invalid_dpop_proof`.
    async fn read(parts: &Parts, auth_state: &AuthRouterState) -> Result<Self, HttpAuthError> {
        if let Some(caller) = caller_by_key(auth_state, parts).await? {
            return by_key(auth_state, parts, caller).await;
        }
        if came_through_the_door(parts) {
            return match bearer_token(&parts.headers)? {
                Some(_) => Err(HttpAuthError::from(AuthError::KeyRefused)),
                None => Err(HttpAuthError::unauthorized(
                    "missing_credentials",
                    "provide Authorization: Bearer <key>",
                )),
            };
        }
        if let Some((token, scheme_is_dpop)) =
            extract_access_token(&parts.headers, auth_state.dpop_mode)?
        {
            return Self::verify_request_token(parts, token, scheme_is_dpop, auth_state).await;
        }
        if let Some(access_cookie) = &auth_state.access_token_cookie
            && let Some(token) = access_cookie.read_unique(&parts.headers)?
        {
            return Self::verify_request_token(parts, &token, false, auth_state).await;
        }

        Err(HttpAuthError::unauthorized(
            "missing_credentials",
            "provide Authorization: Bearer <token>",
        ))
    }
}

/// Extract an access token from `Authorization: Bearer <token>` or (when DPoP is enabled)
/// `Authorization: DPoP <token>`.
pub(crate) fn extract_access_token(
    headers: &axum::http::HeaderMap,
    dpop_mode: DpopMode,
) -> Result<Option<(&str, bool)>, HttpAuthError> {
    if dpop_mode == DpopMode::Disabled {
        return bearer_token(headers)
            .map(|tok| tok.map(|t| (t, false)))
            .map_err(HttpAuthError::from);
    }
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(HttpAuthError::unauthorized(
            "invalid_token",
            "duplicate Authorization header rejected",
        ));
    }
    let raw = value.to_str().map_err(|_| {
        HttpAuthError::unauthorized("invalid_token", "invalid Authorization header")
    })?;
    if let Some(tok) = raw.strip_prefix("DPoP ") {
        if tok.is_empty() || tok.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(AuthError::InvalidDpopProof.into());
        }
        return Ok(Some((tok, true)));
    }
    if let Some(tok) = raw.strip_prefix("Bearer ") {
        if tok.is_empty() || tok.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(HttpAuthError::unauthorized(
                "invalid_token",
                "expected a Bearer token",
            ));
        }
        return Ok(Some((tok, false)));
    }
    Err(HttpAuthError::unauthorized(
        "invalid_token",
        "expected a Bearer or DPoP token",
    ))
}

/// A service may come with its key and needs no token here. Operator comes only through the door of
/// the operator and names the target organization in `X-Tenant-Id`. An agent acts only through the
/// work handed to it, in routes that take a [`KeyCaller`](super::KeyCaller).
async fn by_key(
    state: &AuthRouterState,
    parts: &Parts,
    caller: Caller,
) -> Result<AuthPrincipal, HttpAuthError> {
    match caller {
        Caller::Service {
            organization,
            service,
            key,
        } => {
            let found = state
                .services
                .service_with_key(organization, service, key, state.clock.as_ref())
                .await?;
            let Some((found, key_row, now)) = found else {
                return Err(HttpAuthError::from(AuthError::KeyRefused));
            };
            if found.status != HolderStatus::Active || !key_row.is_live(now) {
                return Err(HttpAuthError::from(AuthError::KeyRefused));
            }
            Ok(AuthPrincipal {
                principal: Principal::Service(ServicePrincipal {
                    sub: format!("{SERVICE_SUBJECT_PREFIX}{}", found.client_id),
                    client_id: found.client_id,
                    tenant_id: organization,
                    audience: state.jwt.audience().to_owned(),
                }),
                auth_method: "service_key".to_owned(),
                service_token_iat: None,
                service_id: Some(service),
                service_key_id: Some(key),
            })
        }
        Caller::Operator { key } => {
            let tenant_id = operator_tenant_id(parts)?;
            if !state.places.organization_exists(tenant_id).await? {
                return Err(HttpAuthError::from(AuthError::NotFound(
                    "organization not found".to_owned(),
                )));
            }
            Ok(AuthPrincipal {
                principal: Principal::Operator(OperatorPrincipal {
                    key_id: key,
                    tenant_id,
                }),
                auth_method: "operator_key".to_owned(),
                service_token_iat: None,
                service_id: None,
                service_key_id: None,
            })
        }
        Caller::Agent { .. } => Err(HttpAuthError::from(AuthError::InteractivePrincipalRequired)),
    }
}

fn operator_tenant_id(parts: &Parts) -> Result<Uuid, HttpAuthError> {
    let raw = parts.headers.get(TENANT_HEADER).ok_or_else(|| {
        HttpAuthError::bad_request(
            "invalid_tenant_header",
            "X-Tenant-Id header is required for Operator",
        )
    })?;
    let text = raw.to_str().map_err(|_| {
        HttpAuthError::bad_request("invalid_tenant_header", "invalid X-Tenant-Id header")
    })?;
    let tenant_id = Uuid::parse_str(text.trim()).map_err(|_| {
        HttpAuthError::bad_request("invalid_tenant_header", "X-Tenant-Id must be a UUID")
    })?;
    if tenant_id.is_nil() {
        return Err(HttpAuthError::bad_request(
            "invalid_tenant_header",
            "X-Tenant-Id must be a non-nil UUID",
        ));
    }
    Ok(tenant_id)
}

impl<S> FromRequestParts<S> for AuthPrincipal
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let EvenLockedPrincipal(caller) =
            EvenLockedPrincipal::from_request_parts(parts, state).await?;
        if caller.is_locked() {
            return Err(AuthError::SessionLocked.into());
        }
        Ok(caller)
    }
}

/// The caller, also while the screen is locked. Only for what a locked screen has to show and for
/// signing out: everything else takes [`AuthPrincipal`], which answers `423 session_locked`.
#[derive(Debug, Clone)]
pub struct EvenLockedPrincipal(pub AuthPrincipal);

impl<S> FromRequestParts<S> for EvenLockedPrincipal
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        AuthPrincipal::read(parts, &auth_state).await.map(Self)
    }
}

/// Extractor STRICTLY requiring an interactive human session (`Principal::Interactive`).
///
/// Unconditionally rejects a `ServicePrincipal` with `403 interactive_principal_required`.
/// Manual `Debug` prints only `kind` and `locked` without user, tenant, or session identifiers.
#[derive(Clone)]
pub struct InteractiveUserExtractor(pub InteractiveUser);

impl fmt::Debug for InteractiveUserExtractor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InteractiveUserExtractor")
            .field("kind", &PrincipalKind::Interactive)
            .field("locked", &self.0.locked)
            .finish_non_exhaustive()
    }
}

impl<S> FromRequestParts<S> for InteractiveUserExtractor
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = AuthPrincipal::from_request_parts(parts, state).await?;
        let user = auth
            .principal
            .as_interactive()
            .map_err(HttpAuthError::from)?;
        Ok(Self(user.clone()))
    }
}
