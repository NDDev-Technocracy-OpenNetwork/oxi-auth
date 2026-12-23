use crate::access_key::KeyChangeError;
use oxi_auth_verify_core::Refused;
use thiserror::Error;

use crate::contact::ContactError;
use crate::delegation::Rejection;
use crate::merge::{self, MergeError};
use crate::rights::{CatalogError, Denial, Refusal};
use crate::weak_password::SimplePasswordReason;

/// Canonical result type for `oxi-auth-core`.
pub type AuthResult<T> = Result<T, AuthError>;

/// Domain error type covering cryptographic, session, OAuth, MFA, rights, privacy, and store failures.
///
/// Display messages are strictly safe for external logging and HTTP error mapping:
/// they NEVER contain secrets, raw tokens, passwords, PII, or cryptographic key material.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid password input: {0}")]
    InvalidPasswordInput(String),

    #[error("password policy violation: {0}")]
    PasswordPolicyViolation(String),

    #[error("password has appeared in a known breach")]
    PasswordBreached,

    #[error("password is too simple: {}", .0.explanation())]
    PasswordTooSimple(SimplePasswordReason),

    #[error("password check unavailable: {0}")]
    PasswordCheckUnavailable(String),

    #[error("password hashing failed: {0}")]
    PasswordHashFailed(String),

    #[error("weak or unsupported password hash format: {0}")]
    WeakPasswordHash(String),

    #[error("invalid credentials")]
    InvalidCredentials,

    /// A token of ours was refused. The reason, a name from the access token contract, is only for
    /// the log: it helps somebody who is trying to build a token.
    #[error("invalid token")]
    TokenRefused { reason: &'static str },

    #[error("key rotation mismatch: {0}")]
    KeyRotationMismatch(String),

    #[error("invalid token: {0}")]
    InvalidToken(String),

    #[error("invalid token claims: {0}")]
    InvalidClaims(String),

    #[error("invalid session")]
    InvalidSession,

    #[error("session revoked")]
    SessionRevoked,

    #[error("session locked; reauthentication required")]
    SessionLocked,

    #[error("fresh step-up authentication required")]
    StepUpRequired,

    #[error("interactive human principal required")]
    InteractivePrincipalRequired,

    #[error("invalid cookie specification: {0}")]
    InvalidCookie(String),

    #[error("csrf validation failed")]
    CsrfValidationFailed,

    #[error("challenge verification required")]
    ChallengeRequired,

    #[error("invalid DPoP proof")]
    InvalidDpopProof,

    /// A key of an agent, a service or Operator. Whoever shows one never learns more than this.
    #[error("invalid key")]
    KeyRefused,

    #[error("the key is not changed: {0}")]
    KeyNotChanged(#[from] KeyChangeError),

    #[error("mixed credentials rejected")]
    MixedCredentialsRejected,

    #[error("sealing or decryption failure: {0}")]
    SealingError(String),

    #[error("invalid totp configuration: {0}")]
    InvalidTotpConfig(String),

    #[error("invalid totp code")]
    InvalidTotpCode,

    #[error("totp code replay detected")]
    TotpReplayDetected,

    #[error("pending factor enrollment not found or expired")]
    PendingFactorExpired,

    #[error("invalid recovery code")]
    InvalidRecoveryCode,

    #[error("invalid or expired mfa challenge")]
    InvalidMfaChallenge,

    #[error("invalid or expired email otp")]
    InvalidEmailOtp,

    #[error("email otp cannot satisfy mfa or step-up")]
    EmailOtpNotMfa,

    #[error("passkey error: {0}")]
    PasskeyError(String),

    #[error("oauth error: {0}")]
    OAuthError(String),

    /// The answer of an external provider was refused. The reason is a fixed code for the audit log:
    /// a static string cannot carry a piece of the token.
    #[error("oauth verification failed: {0}")]
    OAuthVerificationFailed(&'static str),

    /// An external provider did not answer or refused us. The reason is a fixed code, see above.
    #[error("oauth upstream provider error: {0}")]
    OAuthUpstreamError(&'static str),

    #[error("oauth pkce violation: {0}")]
    PkceViolation(String),

    #[error("oauth state invalid or expired")]
    InvalidOAuthState,

    #[error("external identity already linked to another user")]
    IdentityAlreadyLinked,

    /// Told only to somebody who reads the address: the provider vouches for it, or an invitation
    /// went there.
    #[error("this address belongs to an existing account; sign in to it and link the provider")]
    ExistingAccount,

    /// Says nothing about other organizations.
    #[error("this account does not take part here; an invitation is required")]
    MembershipRequired,

    /// The text is no address. The reason never carries the text itself.
    #[error(transparent)]
    InvalidContact(#[from] ContactError),

    /// Unknown, used or expired, or issued for another organization.
    #[error("the address is not proved; ask for a new code")]
    AddressNotProved,

    /// Of the rules of the project. It says nothing about the person.
    #[error("this way is turned off here")]
    WayTurnedOff,

    /// This membership works only from a trusted network or computer.
    #[error("sign-in is allowed only from a trusted place")]
    NotFromTrustedPlace,

    #[error(transparent)]
    TrustedPlaceRefused(#[from] crate::sign_in::PlaceError),
    #[error(transparent)]
    ScreenPinRefused(#[from] crate::screen_pin::PinRefusal),

    /// The session goes on being locked.
    #[error("wrong PIN, attempts left: {attempts_left}")]
    WrongScreenPin { attempts_left: u32 },
    /// Wrong PIN at or past the configured warning threshold; the session stays locked.
    #[error("wrong PIN, warning: attempts left: {attempts_left}")]
    ScreenPinWarning { attempts_left: u32 },

    /// Too many wrong screen PINs; wait `retry_after_secs` seconds before trying again.
    #[error(
        "too many wrong PINs; retry after {retry_after_secs}s (attempts left: {attempts_left})"
    )]
    ScreenPinPaused {
        attempts_left: u32,
        retry_after_secs: u64,
    },
    #[error("set a PIN first: a locked screen opens only with it")]
    ScreenPinNotSet,
    /// Unknown, used, or expired.
    #[error("start the recovery again")]
    InvalidRecoveryToken,

    /// The person has a new password, and this organization wants to be sure that it was them.
    #[error("somebody of this organization has to confirm that it is you")]
    RecoveryPending,

    /// Tells an employee nothing but this about other organizations.
    #[error("the person takes part in another organization too, so nobody of this one helps them")]
    TakesPartElsewhere,

    /// Only for a project that says so openly, see [`PeopleRules`](crate::people::PeopleRules).
    #[error("nobody signs in with this address")]
    AddressUnknown,

    /// Only for a project that says so openly, see [`PeopleRules`](crate::people::PeopleRules).
    #[error("nobody signs in with this name")]
    NameUnknown,

    #[error("only an employee changes addresses")]
    AddressesByEmployeeOnly,

    #[error("somebody else has already confirmed this contact")]
    ContactTaken,

    /// What was typed cannot be a name the project gives to people. It never carries the text.
    #[error("this cannot be such a name: 1 to 128 characters without line breaks")]
    InvalidName,

    #[error("this address does not belong to any site of the server")]
    UnknownSite,

    #[error("cannot remove last authentication method")]
    LastAuthMethodGuard,

    #[error("telegram authentication verification failed: {0}")]
    TelegramAuthFailed(String),

    #[error("telegram assertion replay detected")]
    TelegramReplayDetected,

    #[error("insufficient scope: {0}")]
    InsufficientScope(String),

    #[error("access denied: {0}")]
    AccessDenied(String),

    /// A right is missing at a place. What it says and its code are what the caller may know.
    #[error("{0}")]
    Denied(Denial),

    /// The rule of handing out says no. The text is for whoever tried.
    #[error("{0}")]
    Refused(Refusal),

    #[error("cannot remove or demote last organization owner")]
    LastOwnerGuard,

    #[error("tenant isolation violation")]
    TenantIsolationViolation,

    #[error(transparent)]
    ConsentRefused(#[from] crate::consent::Refusal),

    #[error("erasure blocked by legal hold: {0}")]
    LegalHoldActive(String),

    #[error(transparent)]
    ErasureRefused(#[from] crate::erasure::RequestRefusal),

    #[error(transparent)]
    ErasureStage(#[from] crate::erasure::StageError),

    #[error(transparent)]
    ErasureNotYet(#[from] crate::erasure::NotYet),

    #[error(transparent)]
    ErasureNotFinished(#[from] crate::erasure::NotFinished),

    #[error(transparent)]
    ErasureStopped(#[from] crate::erasure::ReplayStop),

    #[error(transparent)]
    ErasureStepOrder(#[from] crate::erasure::OrderError),

    /// A command about work handed to an agent. The caller is shown [`Rejection::for_caller`], the
    /// rest is for the audit log.
    #[error("the command was refused: {}", .0.for_caller().code())]
    WorkRefused(Box<Rejection>),

    /// Two records of a person were not joined, or a merge was not undone.
    #[error(transparent)]
    NotMerged(Box<MergeError>),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("no key is currently allowed to sign")]
    NoSigningKey,

    /// Too many password failures in a row from devices this person has never used.
    #[error("confirm this device by email to sign in")]
    DeviceConfirmationRequired,

    /// Too many second-factor failures in a row from devices not known for the second factor.
    #[error("too many wrong codes; use a known device, a recovery code, or ask for help")]
    SecondFactorLocked,

    /// Somebody else is changing the same data. Nothing was done, the same request may succeed.
    #[error("the data is being changed by another request; try again")]
    Busy,

    /// More passwords wait to be checked than can be done in time. Says nothing about this one.
    #[error("too many people are signing in; try again in {retry_after_secs}s")]
    PasswordQueueFull { retry_after_secs: u64 },

    #[error("store backend unavailable: {0}")]
    StoreUnavailable(String),

    #[error("internal serialization error: {0}")]
    Serialization(String),
}

impl AuthError {
    /// Stable machine-readable error code for structured JSON responses and scrubbed telemetry.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "invalid_config",
            Self::InvalidPasswordInput(_) => "invalid_password_input",
            Self::PasswordPolicyViolation(_) => "password_policy_violation",
            Self::PasswordBreached => "password_breached",
            Self::PasswordTooSimple(reason) => reason.code(),
            Self::PasswordCheckUnavailable(_) => "password_check_unavailable",
            Self::PasswordHashFailed(_) => "password_hash_failed",
            Self::WeakPasswordHash(_) => "weak_password_hash",
            Self::InvalidCredentials => "invalid_credentials",
            Self::TokenRefused { .. } => "invalid_token",
            Self::KeyRotationMismatch(_) => "key_rotation_mismatch",
            Self::InvalidToken(_) => "invalid_token",
            Self::InvalidClaims(_) => "invalid_claims",
            Self::InvalidSession => "invalid_session",
            Self::SessionRevoked => "session_revoked",
            Self::SessionLocked => "session_locked",
            Self::StepUpRequired => "step_up_required",
            Self::InteractivePrincipalRequired => "interactive_principal_required",
            Self::InvalidCookie(_) => "invalid_cookie",
            Self::CsrfValidationFailed => "csrf_validation_failed",
            Self::ChallengeRequired => "challenge_required",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::KeyRefused => "invalid_api_key",
            Self::KeyNotChanged(_) => "key_not_changed",
            Self::MixedCredentialsRejected => "mixed_credentials_rejected",
            Self::SealingError(_) => "sealing_error",
            Self::InvalidTotpConfig(_) => "invalid_totp_config",
            Self::InvalidTotpCode => "invalid_totp_code",
            Self::TotpReplayDetected => "totp_replay_detected",
            Self::PendingFactorExpired => "pending_factor_expired",
            Self::InvalidRecoveryCode => "invalid_recovery_code",
            Self::InvalidMfaChallenge => "invalid_mfa_challenge",
            Self::InvalidEmailOtp => "invalid_email_otp",
            Self::EmailOtpNotMfa => "email_otp_not_mfa",
            Self::PasskeyError(_) => "passkey_error",
            Self::OAuthError(_) => "oauth_error",
            Self::OAuthVerificationFailed(_) => "oauth_verification_failed",
            Self::OAuthUpstreamError(_) => "oauth_upstream_error",
            Self::PkceViolation(_) => "pkce_violation",
            Self::InvalidOAuthState => "invalid_oauth_state",
            Self::IdentityAlreadyLinked => "identity_already_linked",
            Self::ExistingAccount => "existing_account",
            Self::MembershipRequired => "membership_required",
            Self::InvalidContact(err) => err.code(),
            Self::AddressNotProved => "address_not_proved",
            Self::WayTurnedOff => "way_turned_off",
            Self::NotFromTrustedPlace => "not_from_trusted_place",
            Self::TrustedPlaceRefused(err) => err.code(),
            Self::ScreenPinRefused(_) => "screen_pin_refused",
            Self::WrongScreenPin { .. } => "wrong_screen_pin",
            Self::ScreenPinWarning { .. } => "screen_pin_warning",
            Self::ScreenPinPaused { .. } => "screen_pin_paused",
            Self::ScreenPinNotSet => "screen_pin_not_set",
            Self::InvalidRecoveryToken => "invalid_recovery_token",
            Self::RecoveryPending => "recovery_pending",
            Self::TakesPartElsewhere => "takes_part_elsewhere",
            Self::AddressUnknown => "address_unknown",
            Self::NameUnknown => "name_unknown",
            Self::AddressesByEmployeeOnly => "addresses_by_employee_only",
            Self::ContactTaken => "contact_taken",
            Self::InvalidName => "invalid_name",
            Self::UnknownSite => "unknown_site",
            Self::LastAuthMethodGuard => "last_auth_method_guard",
            Self::TelegramAuthFailed(_) => "telegram_auth_failed",
            Self::TelegramReplayDetected => "telegram_replay_detected",
            Self::InsufficientScope(_) => "insufficient_scope",
            Self::AccessDenied(_) => "access_denied",
            Self::Denied(denial) => denial.for_caller().code(),
            Self::Refused(refusal) => refusal.code(),
            Self::LastOwnerGuard => "last_owner_guard",
            Self::TenantIsolationViolation => "tenant_isolation_violation",
            Self::ConsentRefused(refusal) => refusal.code(),
            Self::LegalHoldActive(_) => "legal_hold_active",
            Self::ErasureRefused(refusal) => match refusal {
                crate::erasure::RequestRefusal::Joined => "erasure_joined",
                crate::erasure::RequestRefusal::AlreadyErased => "already_erased",
                crate::erasure::RequestRefusal::AlreadyAsked => "erasure_already_requested",
                crate::erasure::RequestRefusal::LastOwner { .. } => "last_owner_guard",
                crate::erasure::RequestRefusal::NeedsConfirmation => "step_up_required",
                crate::erasure::RequestRefusal::GraceBeyondTerm => "erasure_grace_beyond_term",
                crate::erasure::RequestRefusal::ReturnBeforeRequest => {
                    "erasure_return_before_request"
                }
            },
            Self::ErasureStage(err) => match err {
                crate::erasure::StageError::TooLate => "erasure_too_late",
                crate::erasure::StageError::Over => "erasure_over",
                crate::erasure::StageError::NoSuchHold => "erasure_no_such_hold",
                crate::erasure::StageError::NeedsConfirmation => "step_up_required",
                crate::erasure::StageError::AnotherRestore => "erasure_another_restore",
                crate::erasure::StageError::NotSent => "erasure_not_sent",
                crate::erasure::StageError::OnlyOperator => "access_denied",
                crate::erasure::StageError::OwnHold => "erasure_own_hold",
                crate::erasure::StageError::DateNotAllowed => "erasure_date_not_allowed",
            },
            Self::ErasureNotYet(err) => match err {
                crate::erasure::NotYet::CanComeBack { .. } => "erasure_waiting",
                crate::erasure::NotYet::Held { .. } => "legal_hold_active",
                crate::erasure::NotYet::HoldsNotConfirmed { .. } => "erasure_holds_not_confirmed",
                crate::erasure::NotYet::Joined { .. } => "erasure_joined",
                crate::erasure::NotYet::NumbersMissing { .. } => "erasure_numbers_missing",
                crate::erasure::NotYet::NotWaiting => "erasure_not_waiting",
            },
            Self::ErasureNotFinished(_) => "erasure_not_finished",
            Self::ErasureStopped(_) => "erasure_replay_stopped",
            Self::ErasureStepOrder(_) => "erasure_step_not_ready",
            Self::WorkRefused(rejection) => rejection.for_caller().code(),
            Self::NotMerged(error) => error.code(),
            Self::Conflict(_) => "conflict",
            Self::NotFound(_) => "not_found",
            Self::RateLimited { .. } => "rate_limited",
            Self::NoSigningKey => "no_signing_key",
            Self::DeviceConfirmationRequired => "device_confirmation_required",
            Self::SecondFactorLocked => "second_factor_locked",
            Self::Busy => "busy",
            Self::PasswordQueueFull { .. } => "password_queue_full",
            Self::StoreUnavailable(_) => "store_unavailable",
            Self::Serialization(_) => "serialization_error",
        }
    }
}

impl From<Rejection> for AuthError {
    fn from(rejection: Rejection) -> Self {
        Self::WorkRefused(Box::new(rejection))
    }
}

impl From<CatalogError> for AuthError {
    fn from(err: CatalogError) -> Self {
        Self::InvalidConfig(err.to_string())
    }
}

impl From<MergeError> for AuthError {
    fn from(error: MergeError) -> Self {
        Self::NotMerged(Box::new(error))
    }
}

impl From<merge::Refusal> for AuthError {
    fn from(refusal: merge::Refusal) -> Self {
        MergeError::Refused(refusal).into()
    }
}

impl From<Refusal> for AuthError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<Refused> for AuthError {
    fn from(refused: Refused) -> Self {
        Self::TokenRefused {
            reason: refused.reason().as_str(),
        }
    }
}
