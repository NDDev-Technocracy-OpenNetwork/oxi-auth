use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AuthError, AuthResult};
use crate::session::has_second_factor;

/// Interactive human principal backed by a live bound session (`sid`) and current membership version.
///
/// It says who somebody is and not what they may do: that is asked from the database for one
/// permission at one place, see [`crate::ports::RoleStore`].
///
/// Only `InteractiveUser` is permitted to perform human credential mutations (TOTP, Passkeys,
/// recovery codes, OAuth account linking, revoke-all).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveUser {
    pub person_id: Uuid,
    pub tenant_id: Uuid,
    pub membership_id: Uuid,
    /// The place this session was opened at.
    pub place_id: Uuid,
    pub sid: String,
    pub client_id: String,
    pub auth_time: DateTime<Utc>,
    /// The last fresh confirmation before an important action.
    pub confirmed_at: DateTime<Utc>,
    pub amr: Vec<String>,
    pub membership_ver: u64,
    pub active: bool,
    pub locked: bool,
}

impl InteractiveUser {
    /// Returns true if the user authenticated with an actual cryptographic MFA factor (`totp` or `passkey`).
    ///
    /// Strictly excludes `email_otp` (NIST SP 800-63B-4 §3.1.3 prohibits email as MFA/step-up).
    pub fn has_verified_mfa(&self) -> bool {
        has_second_factor(&self.amr)
    }

    /// Enforce that this interactive session is active, unlocked, bound to a live `sid`,
    /// confirmed within `max_age`, and satisfied MFA if `mfa_enrolled` is true.
    pub fn require_fresh_step_up(
        &self,
        now: DateTime<Utc>,
        max_age: Duration,
        mfa_enrolled: bool,
    ) -> AuthResult<()> {
        if !self.active {
            return Err(AuthError::AccessDenied("user account inactive".to_owned()));
        }
        if self.locked {
            return Err(AuthError::SessionLocked);
        }
        if self.sid.trim().is_empty() {
            return Err(AuthError::InvalidSession);
        }
        let age = now.signed_duration_since(self.confirmed_at);
        if age < Duration::zero() || age > max_age {
            return Err(AuthError::StepUpRequired);
        }
        if mfa_enrolled && !self.has_verified_mfa() {
            return Err(AuthError::StepUpRequired);
        }
        Ok(())
    }
}

/// A program of an organization, with its key or with a token got for the key.
///
/// Uses the isolated `service:<client_id>` subject namespace and can NEVER impersonate
/// an interactive human or mutate human login factors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePrincipal {
    pub client_id: String,
    pub sub: String,
    pub tenant_id: Uuid,
    pub audience: String,
}

/// Operator, acting inside one organization through the local operator door.
///
/// Has no JWT token and can NEVER impersonate an interactive human, mutate human login factors,
/// or delegate work to an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPrincipal {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
}

/// Distinct principal variants enforcing compile-time and runtime authority separation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Principal {
    Interactive(InteractiveUser),
    Service(ServicePrincipal),
    Operator(OperatorPrincipal),
}

/// Stable principal kind discriminant embedded into HTTP profile DTOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Interactive,
    Service,
    Operator,
}

impl Principal {
    pub fn kind(&self) -> PrincipalKind {
        match self {
            Self::Interactive(_) => PrincipalKind::Interactive,
            Self::Service(_) => PrincipalKind::Service,
            Self::Operator(_) => PrincipalKind::Operator,
        }
    }

    pub fn tenant_id(&self) -> Uuid {
        match self {
            Self::Interactive(u) => u.tenant_id,
            Self::Service(s) => s.tenant_id,
            Self::Operator(n) => n.tenant_id,
        }
    }

    pub fn subject_id(&self) -> String {
        match self {
            Self::Interactive(u) => u.person_id.to_string(),
            Self::Service(s) => s.sub.clone(),
            Self::Operator(n) => format!("operator:{}", n.key_id),
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        match self {
            Self::Interactive(u) => Some(&u.sid),
            Self::Service(_) | Self::Operator(_) => None,
        }
    }

    /// Extract an [`InteractiveUser`] reference or fail closed with [`AuthError::InteractivePrincipalRequired`].
    pub fn as_interactive(&self) -> AuthResult<&InteractiveUser> {
        match self {
            Self::Interactive(user) => Ok(user),
            Self::Service(_) | Self::Operator(_) => Err(AuthError::InteractivePrincipalRequired),
        }
    }

    /// Extract an [`OperatorPrincipal`] reference when the caller came as Operator through the operator door.
    pub const fn as_operator(&self) -> Option<&OperatorPrincipal> {
        match self {
            Self::Operator(oxi) => Some(oxi),
            Self::Interactive(_) | Self::Service(_) => None,
        }
    }
}
