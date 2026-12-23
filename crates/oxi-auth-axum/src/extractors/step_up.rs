//! Fresh step-up and mandatory MFA enrollment.

use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::{KeyTextError, PresentedKey};
use oxi_auth_core::one_time;
use oxi_auth_core::ports::{FactorStore, MembershipStore};
use oxi_auth_core::principal::{InteractiveUser, PrincipalKind};
use oxi_auth_core::rights;
use oxi_auth_core::sign_in::{Confirmation, Confirmed, ImportantAction, Proofs, confirm};
use oxi_auth_core::totp::MfaEnrollmentSessionRecord;
use oxi_auth_verify::bearer_token;
use oxi_auth_verify_core::Reason;
use uuid::Uuid;

use super::InteractiveUserExtractor;
use super::key::came_through_the_door;
use crate::error::HttpAuthError;
use crate::state::AuthRouterState;
use crate::verifier::refused;

/// Extractor enforcing fresh step-up authentication on human credential mutations:
/// - Strictly requires `InteractiveUser` (rejects M2M services).
/// - Requires unlocked session & live bound `sid`.
/// - Requires a fresh proof of the strongest thing the person has, see
///   [`confirm`](oxi_auth_core::sign_in::confirm). A refresh keeps the time of the proof.
///
/// Manual `Debug` prints only `kind` and `locked` without user, tenant, or session identifiers.
#[derive(Clone)]
pub struct RequireFreshAuth(pub InteractiveUser);

impl fmt::Debug for RequireFreshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireFreshAuth")
            .field("kind", &PrincipalKind::Interactive)
            .field("locked", &self.0.locked)
            .finish_non_exhaustive()
    }
}

impl<S> FromRequestParts<S> for RequireFreshAuth
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        let InteractiveUserExtractor(user) =
            InteractiveUserExtractor::from_request_parts(parts, state).await?;
        require_fresh_step_up(&auth_state, &user, auth_state.clock.now()).await?;
        Ok(Self(user))
    }
}

/// Whether the person has just confirmed who they are, for a question about a right that needs it.
/// The same rule as [`RequireFreshAuth`].
pub async fn confirmation_of(
    state: &AuthRouterState,
    user: &InteractiveUser,
) -> Result<rights::Confirmation, HttpAuthError> {
    match require_fresh_step_up(state, user, state.clock.now()).await {
        Ok(()) => Ok(rights::Confirmation::Fresh),
        Err(err) if err.code == AuthError::StepUpRequired.code() => {
            Ok(rights::Confirmation::Absent)
        }
        Err(err) => Err(err),
    }
}

/// The rule of [`RequireFreshAuth`] for a room that needs it only for some of its requests.
pub(crate) async fn require_fresh_step_up(
    state: &AuthRouterState,
    user: &InteractiveUser,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    let ways = state
        .factors
        .ways_of(user.tenant_id, user.person_id)
        .await?
        .ok_or(AuthError::SessionRevoked)?;
    let rules = &state.sign_in_rules;
    user.require_fresh_step_up(now, rules.confirmation(), false)?;
    let proofs = Proofs::parse(user.amr.iter().map(String::as_str));
    let last = Confirmation {
        proofs: &proofs,
        at: user.auth_time,
    };
    match confirm(ImportantAction::OwnAccess, ways, rules, last, now) {
        Confirmed::Yes => Ok(()),
        Confirmed::Prove(_) | Confirmed::SetUp(_) => Err(AuthError::StepUpRequired.into()),
    }
}

/// Caller identity permitted on MFA enrollment & confirmation endpoints (`/totp/enroll`,
/// `/totp/confirm`, `/passkeys/register/start`, `/passkeys/register/finish`).
#[derive(Clone)]
pub(crate) enum MfaEnrollmentCaller {
    /// Normal interactive user who satisfied [`RequireFreshAuth`].
    FreshInteractive(InteractiveUser),
    /// Tightly scoped mandatory MFA enrollment session issued at login when the membership requires a second factor
    /// and the user has no MFA factor enrolled yet.
    EnrollmentOnly(MfaEnrollmentSessionRecord),
}

impl fmt::Debug for MfaEnrollmentCaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FreshInteractive(user) => f
                .debug_struct("FreshInteractive")
                .field("kind", &PrincipalKind::Interactive)
                .field("locked", &user.locked)
                .finish_non_exhaustive(),
            Self::EnrollmentOnly(_) => f
                .debug_struct("EnrollmentOnly")
                .field("kind", &PrincipalKind::Interactive)
                .finish_non_exhaustive(),
        }
    }
}

impl MfaEnrollmentCaller {
    pub(crate) fn tenant_id(&self) -> Uuid {
        match self {
            Self::FreshInteractive(u) => u.tenant_id,
            Self::EnrollmentOnly(e) => e.tenant_id,
        }
    }

    pub(crate) fn person_id(&self) -> Uuid {
        match self {
            Self::FreshInteractive(u) => u.person_id,
            Self::EnrollmentOnly(e) => e.person_id,
        }
    }

    pub(crate) fn session_id(&self) -> &str {
        match self {
            Self::FreshInteractive(u) => &u.sid,
            Self::EnrollmentOnly(e) => &e.enrollment_sid,
        }
    }
}

/// Extractor permitting EITHER a full [`RequireFreshAuth`] interactive user OR a tightly scoped
/// `mfa-enroll+jwt` mandatory MFA enrollment token (and strictly rejecting M2M services
/// and stale sessions).
#[derive(Debug, Clone)]
pub(crate) struct RequireFreshOrMfaEnrollment(pub(crate) MfaEnrollmentCaller);

impl<S> FromRequestParts<S> for RequireFreshOrMfaEnrollment
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        let now = auth_state.clock.now();

        if !came_through_the_door(parts)
            && let Ok(Some(token)) = bearer_token(&parts.headers)
            && matches!(PresentedKey::parse(token), Err(KeyTextError::NotAKey))
        {
            match auth_state.jwt.verify_mfa_enrollment_token(token, now) {
                Ok(claims) => {
                    let (tenant_id, person_id) = (claims.tenant_id, claims.sub);
                    auth_state.sites.check_tenant(parts, tenant_id)?;

                    let enrollment = one_time::read::<_, MfaEnrollmentSessionRecord>(
                        &*auth_state.one_time,
                        &claims.enrollment_sid,
                        now,
                    )
                    .await
                    .map_err(HttpAuthError::from)?
                    .ok_or_else(|| HttpAuthError::from(AuthError::SessionRevoked))?;
                    if enrollment.tenant_id != tenant_id || enrollment.person_id != person_id {
                        return Err(HttpAuthError::from(AuthError::SessionRevoked));
                    }

                    let user = auth_state
                        .memberships
                        .find_member(tenant_id, person_id)
                        .await
                        .map_err(HttpAuthError::from)?
                        .ok_or_else(|| HttpAuthError::from(AuthError::SessionRevoked))?;
                    if !user.is_active()
                        || enrollment.user_security_epoch != user.person_epoch
                        || enrollment
                            .membership_epoch
                            .is_some_and(|epoch| epoch != user.session_epoch)
                    {
                        return Err(HttpAuthError::from(AuthError::SessionRevoked));
                    }

                    // Enrollment-only tokens are ONLY valid while the user has neither active TOTP nor any active passkey.
                    let ways = auth_state
                        .factors
                        .ways_of(tenant_id, person_id)
                        .await?
                        .ok_or(AuthError::SessionRevoked)?;
                    if ways.has_strong() {
                        return Err(HttpAuthError::from(AuthError::StepUpRequired));
                    }

                    return Ok(Self(MfaEnrollmentCaller::EnrollmentOnly(enrollment)));
                }
                Err(AuthError::TokenRefused { reason }) if reason == Reason::HeaderTyp.as_str() => {
                    // Normal access token (`at+jwt`) — validate via RequireFreshAuth below.
                }
                Err(other) => return Err(refused(other)),
            }
        }

        let RequireFreshAuth(user) = RequireFreshAuth::from_request_parts(parts, state).await?;
        Ok(Self(MfaEnrollmentCaller::FreshInteractive(user)))
    }
}

/// Optional [`RequireFreshAuth`] extractor for routes that serve both unauthenticated login flows
/// and authenticated fresh-step-up flows (e.g., OAuth `LinkAccount` vs `Login`).
pub(crate) struct OptionalFreshAuth(pub(crate) Option<Result<InteractiveUser, HttpAuthError>>);

impl fmt::Debug for OptionalFreshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            None => f.write_str("OptionalFreshAuth(None)"),
            Some(Ok(user)) => f
                .debug_struct("OptionalFreshAuth")
                .field("kind", &PrincipalKind::Interactive)
                .field("locked", &user.locked)
                .finish_non_exhaustive(),
            Some(Err(err)) => f
                .debug_tuple("OptionalFreshAuth")
                .field(&Err::<&str, _>(err))
                .finish(),
        }
    }
}

impl<S> FromRequestParts<S> for OptionalFreshAuth
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        let has_access_cookie = auth_state
            .access_token_cookie
            .as_ref()
            .is_some_and(|cookie| !matches!(cookie.read_unique(&parts.headers), Ok(None)));
        if !parts.headers.contains_key(AUTHORIZATION) && !has_access_cookie {
            return Ok(Self(None));
        }
        let outcome = RequireFreshAuth::from_request_parts(parts, state)
            .await
            .map(|RequireFreshAuth(user)| user);
        Ok(Self(Some(outcome)))
    }
}
