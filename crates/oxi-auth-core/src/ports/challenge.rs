//! Vendor-agnostic anti-bot / human-challenge verification port.
//!
//! Optional per-deployment defense mounted on anonymous high-cost or enumeration-sensitive entry
//! points (`login`, `login/code`, `email-otp/start`, `mfa/email/start`, `phone-code/start`,
//! `phone-code/verify`, `own/{way}/start`, `recovery`, `register`, `oauth/start`,
//! `passkeys/auth/start`) before Argon2id hashing, telephony, or mail delivery. Defaults to
//! [`NoopChallengeGate`].

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use crate::error::AuthResult;

/// Sensitive anonymous entry-point action inspected by a [`ChallengeGate`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeAction {
    Login,
    EmailOtpStart,
    PhoneCodeStart,
    OwnNameStart,
    RecoveryStart,
    Register,
    OAuthStart,
    PasskeyAuthStart,
}

impl ChallengeAction {
    /// Stable lowercase action name for policy routing and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::EmailOtpStart => "email_otp_start",
            Self::PhoneCodeStart => "phone_code_start",
            Self::OwnNameStart => "own_name_start",
            Self::RecoveryStart => "recovery_start",
            Self::Register => "register",
            Self::OAuthStart => "oauth_start",
            Self::PasskeyAuthStart => "passkey_auth_start",
        }
    }
}

/// Request context supplied to [`ChallengeGate::verify`].
///
/// Manual `Debug` redacts `client_ip` and `token` so neither user IPs nor challenge assertions leak
/// into technical logs.
#[derive(Clone, Copy)]
pub struct ChallengeContext<'a> {
    pub action: ChallengeAction,
    pub client_ip: &'a str,
    pub host: &'a str,
    pub token: Option<&'a str>,
}

impl fmt::Debug for ChallengeContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeContext")
            .field("action", &self.action)
            .field("client_ip", &"[REDACTED]")
            .field("host", &self.host)
            .field("token", &self.token.map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Opt-in vendor-agnostic challenge gate evaluated before expensive anonymous auth operations.
///
/// Return `Ok(())` to admit the request, `Err(AuthError::ChallengeRequired)` to reject with
/// `403 challenge_required`, or `Err(AuthError::StoreUnavailable(_))` on upstream unavailability.
#[dynosaur::dynosaur(pub DynChallengeGate = dyn(box) ChallengeGate)]
pub trait ChallengeGate: Send + Sync {
    fn verify(&self, ctx: ChallengeContext<'_>) -> impl Future<Output = AuthResult<()>> + Send;
}

impl<T: ChallengeGate + ?Sized> ChallengeGate for Arc<T> {
    fn verify(&self, ctx: ChallengeContext<'_>) -> impl Future<Output = AuthResult<()>> + Send {
        (**self).verify(ctx)
    }
}

/// Default pass-through [`ChallengeGate`] that admits every request without external checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopChallengeGate;

impl ChallengeGate for NoopChallengeGate {
    async fn verify(&self, _ctx: ChallengeContext<'_>) -> AuthResult<()> {
        Ok(())
    }
}
