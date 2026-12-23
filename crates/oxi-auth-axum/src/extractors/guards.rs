//! Guard of the organization.

use std::fmt;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::principal::Principal;
use uuid::Uuid;

use super::{AuthPrincipal, TENANT_HEADER};
use crate::error::HttpAuthError;
use crate::http_hardening::has_control_byte;
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::state::AuthRouterState;

/// Extractor verifying strict tenant isolation from the authenticated principal.
///
/// For people and services, `X-Tenant-Id` can never escalate or switch tenants. For Operator coming
/// through the operator door, `X-Tenant-Id` names the target organization.
/// Manual `Debug` prints only `kind` and `locked` without tenant, person, or session identifiers.
#[derive(Clone)]
pub struct RequireTenant {
    pub tenant_id: Uuid,
    pub principal: AuthPrincipal,
}

impl fmt::Debug for RequireTenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireTenant")
            .field("kind", &self.principal.kind())
            .field("locked", &self.principal.is_locked())
            .finish_non_exhaustive()
    }
}

impl RequireTenant {
    pub(crate) async fn from_principal(
        auth_state: &AuthRouterState,
        parts: &Parts,
        principal: AuthPrincipal,
    ) -> Result<Self, HttpAuthError> {
        let now = auth_state.clock.now();

        let mut tenant_headers = parts.headers.get_all(TENANT_HEADER).iter();
        if let Some(raw_hdr) = tenant_headers.next() {
            if tenant_headers.next().is_some() {
                return Err(HttpAuthError::bad_request(
                    "invalid_tenant_header",
                    "duplicate X-Tenant-Id header rejected",
                ));
            }
            let hdr_str = raw_hdr.to_str().map_err(|_| {
                HttpAuthError::bad_request("invalid_tenant_header", "invalid X-Tenant-Id header")
            })?;
            if hdr_str.len() > 64 || has_control_byte(hdr_str.as_bytes()) {
                return Err(HttpAuthError::bad_request(
                    "invalid_tenant_header",
                    "invalid X-Tenant-Id header",
                ));
            }
            let requested = Uuid::parse_str(hdr_str.trim()).map_err(|_| {
                HttpAuthError::bad_request("invalid_tenant_header", "X-Tenant-Id must be a UUID")
            })?;
            if requested != principal.tenant_id() {
                let mut ev = AuthAuditEvent::new(
                    principal.tenant_id(),
                    AuthAuditAction::AccessDenied,
                    AuditOutcome::SecurityAlert,
                    now,
                )
                .with_error_code("tenant_isolation_violation");
                if let Principal::Interactive(ref u) = principal.principal {
                    ev = ev.with_actor(u.person_id).with_session(u.sid.clone());
                }
                record_audit_and_telemetry(auth_state, ev, "/<unmatched>", "4xx").await;
                return Err(HttpAuthError::from(AuthError::TenantIsolationViolation));
            }
        }

        Ok(Self {
            tenant_id: principal.tenant_id(),
            principal,
        })
    }
}

impl<S> FromRequestParts<S> for RequireTenant
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        let principal = AuthPrincipal::from_request_parts(parts, state).await?;
        Self::from_principal(&auth_state, parts, principal).await
    }
}
