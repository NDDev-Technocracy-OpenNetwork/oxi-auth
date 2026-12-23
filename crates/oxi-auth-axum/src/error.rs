use std::fmt;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use oxi_auth_core::AuthError;
use oxi_auth_core::consent;
use oxi_auth_core::contact::ContactError;
use oxi_auth_core::delegation::RejectionAnswer;
use oxi_auth_core::dto::ErrorResponse;
use oxi_auth_core::erasure::{NotYet, RequestRefusal, StageError};
use oxi_auth_core::merge::{MergeError, RefusalAnswer};
use oxi_auth_core::rights::{DenialAnswer, Refusal};
use oxi_auth_core::sign_in::PlaceError;

use crate::events::ErrorCode;

/// Panic-free HTTP error wrapper mapping domain [`AuthError`] variants to safe status codes
/// and machine-readable JSON envelopes without leaking secrets, PII, or account existence.
#[derive(Debug)]
pub struct HttpAuthError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after_secs: Option<u64>,
}

impl HttpAuthError {
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    pub fn service_unavailable(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }
}

impl From<AuthError> for HttpAuthError {
    fn from(err: AuthError) -> Self {
        let code = err.code();
        match &err {
            AuthError::InvalidCredentials
            | AuthError::WrongScreenPin { .. }
            | AuthError::ScreenPinWarning { .. }
            | AuthError::TokenRefused { .. }
            | AuthError::InvalidSession
            | AuthError::SessionRevoked
            | AuthError::InvalidTotpCode
            | AuthError::TotpReplayDetected
            | AuthError::InvalidRecoveryCode
            | AuthError::InvalidMfaChallenge
            | AuthError::InvalidEmailOtp
            | AuthError::AddressNotProved
            | AuthError::InvalidRecoveryToken
            | AuthError::KeyRefused
            | AuthError::InvalidOAuthState
            | AuthError::TelegramReplayDetected
            | AuthError::InvalidDpopProof => Self {
                status: StatusCode::UNAUTHORIZED,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            // Scrub internal verification/library details and key-id oracles from 401 answers.
            AuthError::InvalidToken(_) => Self {
                status: StatusCode::UNAUTHORIZED,
                code,
                message: "invalid token".to_owned(),
                retry_after_secs: None,
            },
            AuthError::InvalidClaims(_) => Self {
                status: StatusCode::UNAUTHORIZED,
                code,
                message: "invalid token claims".to_owned(),
                retry_after_secs: None,
            },
            AuthError::PasskeyError(_) => Self {
                status: StatusCode::UNAUTHORIZED,
                code,
                message: "passkey verification failed".to_owned(),
                retry_after_secs: None,
            },
            AuthError::TelegramAuthFailed(_) => Self {
                status: StatusCode::UNAUTHORIZED,
                code,
                message: "telegram authentication failed".to_owned(),
                retry_after_secs: None,
            },
            AuthError::Refused(refusal) => Self {
                status: match refusal {
                    Refusal::PlaceNotFound { .. } => StatusCode::NOT_FOUND,
                    Refusal::UnknownPermissions { .. }
                    | Refusal::DenyOnlyAtRoot { .. }
                    | Refusal::OwnerOnlyAtRoot
                    | Refusal::OwnerRoleHasNoList
                    | Refusal::RootDoesNotMove
                    | Refusal::PlaceUnderItself
                    | Refusal::DifferentPeople => StatusCode::BAD_REQUEST,
                    Refusal::LastOwner
                    | Refusal::OwnerHasDeny { .. }
                    | Refusal::TooManyWearers { .. } => StatusCode::CONFLICT,
                    Refusal::ActorInactive
                    | Refusal::OwnRights
                    | Refusal::OwnRole { .. }
                    | Refusal::OnlyOwner
                    | Refusal::Exceeds { .. } => StatusCode::FORBIDDEN,
                },
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::Denied(denial) => Self {
                status: denied_status(denial.for_caller()),
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::StepUpRequired
            | AuthError::InteractivePrincipalRequired
            | AuthError::InsufficientScope(_)
            | AuthError::AccessDenied(_)
            | AuthError::WayTurnedOff
            | AuthError::NotFromTrustedPlace
            | AuthError::MembershipRequired
            | AuthError::RecoveryPending
            | AuthError::AddressesByEmployeeOnly
            | AuthError::TakesPartElsewhere
            | AuthError::TenantIsolationViolation
            | AuthError::CsrfValidationFailed
            | AuthError::ChallengeRequired
            | AuthError::EmailOtpNotMfa
            | AuthError::DeviceConfirmationRequired
            | AuthError::SecondFactorLocked => Self {
                status: StatusCode::FORBIDDEN,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::SessionLocked => Self {
                status: StatusCode::LOCKED,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::IdentityAlreadyLinked
            | AuthError::ExistingAccount
            | AuthError::ContactTaken
            | AuthError::ScreenPinNotSet
            | AuthError::LastOwnerGuard
            | AuthError::LastAuthMethodGuard
            | AuthError::KeyNotChanged(_) => Self {
                status: StatusCode::CONFLICT,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::Conflict(_) => Self::conflict(code, "conflict"),
            AuthError::ErasureRefused(refusal) => Self {
                status: match refusal {
                    RequestRefusal::NeedsConfirmation => StatusCode::FORBIDDEN,
                    RequestRefusal::GraceBeyondTerm | RequestRefusal::ReturnBeforeRequest => {
                        StatusCode::BAD_REQUEST
                    }
                    RequestRefusal::Joined
                    | RequestRefusal::AlreadyErased
                    | RequestRefusal::AlreadyAsked
                    | RequestRefusal::LastOwner { .. } => StatusCode::CONFLICT,
                },
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::ErasureStage(stage_err) => Self {
                status: match stage_err {
                    StageError::OnlyOperator
                    | StageError::OwnHold
                    | StageError::NeedsConfirmation => StatusCode::FORBIDDEN,
                    StageError::NoSuchHold => StatusCode::NOT_FOUND,
                    StageError::DateNotAllowed => StatusCode::BAD_REQUEST,
                    StageError::TooLate
                    | StageError::Over
                    | StageError::AnotherRestore
                    | StageError::NotSent => StatusCode::CONFLICT,
                },
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::ErasureNotYet(not_yet) => Self {
                status: match not_yet {
                    NotYet::NumbersMissing { .. } => StatusCode::BAD_REQUEST,
                    NotYet::CanComeBack { .. }
                    | NotYet::Held { .. }
                    | NotYet::HoldsNotConfirmed { .. }
                    | NotYet::Joined { .. }
                    | NotYet::NotWaiting => StatusCode::CONFLICT,
                },
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::ErasureNotFinished(_) | AuthError::ErasureStepOrder(_) => Self {
                status: StatusCode::CONFLICT,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::ErasureStopped(_) => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code,
                message: "erasure journal replay stopped; service not ready".to_owned(),
                retry_after_secs: None,
            },
            AuthError::LegalHoldActive(_) => Self {
                status: StatusCode::CONFLICT,
                code,
                message: "erasure blocked by legal hold".to_owned(),
                retry_after_secs: None,
            },
            AuthError::ConsentRefused(refusal) => match refusal {
                consent::Refusal::PendingTerm => Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    code,
                    message: "internal authentication error".to_owned(),
                    retry_after_secs: None,
                },
                other => Self {
                    status: match other {
                        consent::Refusal::NoSuchVersion
                        | consent::Refusal::NoSuchText
                        | consent::Refusal::NothingPending => StatusCode::NOT_FOUND,
                        consent::Refusal::RepresentationEnded
                        | consent::Refusal::OwnRepresentative
                        | consent::Refusal::RepresentativeWithoutAccount => StatusCode::FORBIDDEN,
                        consent::Refusal::OutdatedVersion { .. }
                        | consent::Refusal::RequestTaken
                        | consent::Refusal::WithdrawalNotNow { .. }
                        | consent::Refusal::TooManyPending
                        | consent::Refusal::ClockBehind { .. } => StatusCode::CONFLICT,
                        consent::Refusal::PendingTerm => StatusCode::INTERNAL_SERVER_ERROR,
                    },
                    code,
                    message: err.to_string(),
                    retry_after_secs: None,
                },
            },
            AuthError::UnknownSite => Self {
                status: StatusCode::MISDIRECTED_REQUEST,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::NotFound(_) => Self {
                status: StatusCode::NOT_FOUND,
                code,
                message: "not found".to_owned(),
                retry_after_secs: None,
            },
            AuthError::AddressUnknown
            | AuthError::NameUnknown
            | AuthError::PendingFactorExpired => Self {
                status: StatusCode::NOT_FOUND,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::NotMerged(error) => Self {
                status: match &**error {
                    MergeError::Refused(refusal) => match refusal.for_caller() {
                        RefusalAnswer::RightsMissing
                        | RefusalAnswer::AdministratorNeeded
                        | RefusalAnswer::ProofNeeded => StatusCode::FORBIDDEN,
                        _ => StatusCode::CONFLICT,
                    },
                    MergeError::Outdated => StatusCode::CONFLICT,
                    MergeError::NeedsConfirmation(_) | MergeError::RefusedByRule { .. } => {
                        StatusCode::FORBIDDEN
                    }
                    MergeError::RuleFailed { .. } => StatusCode::SERVICE_UNAVAILABLE,
                },
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::WorkRefused(rejection) => {
                let answer = rejection.for_caller();
                let status = work_status(&answer);
                let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
                    "internal authentication error".to_owned()
                } else {
                    err.to_string()
                };
                Self {
                    status,
                    code,
                    message,
                    retry_after_secs: None,
                }
            }
            AuthError::RateLimited { retry_after_secs }
            | AuthError::ScreenPinPaused {
                retry_after_secs, ..
            } => Self {
                status: StatusCode::TOO_MANY_REQUESTS,
                code,
                message: err.to_string(),
                retry_after_secs: Some(*retry_after_secs),
            },
            AuthError::TrustedPlaceRefused(place_err) => Self {
                status: match place_err {
                    PlaceError::LocksOutTheAuthor => StatusCode::CONFLICT,
                    PlaceError::NotANetwork
                    | PlaceError::BitsAfterMask
                    | PlaceError::TooWide(_) => StatusCode::BAD_REQUEST,
                },
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            AuthError::InvalidContact(
                ContactError::StoredKeyMalformed | ContactError::StoredKeyOutdated,
            ) => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code,
                message: "internal authentication error".to_owned(),
                retry_after_secs: None,
            },
            AuthError::InvalidConfig(_) => Self {
                status: StatusCode::BAD_REQUEST,
                code,
                message: "invalid configuration".to_owned(),
                retry_after_secs: None,
            },
            AuthError::InvalidPasswordInput(_)
            | AuthError::InvalidName
            | AuthError::PasswordPolicyViolation(_)
            | AuthError::PasswordBreached
            | AuthError::PasswordTooSimple(_)
            | AuthError::MixedCredentialsRejected
            | AuthError::PkceViolation(_)
            | AuthError::OAuthError(_)
            | AuthError::InvalidContact(_)
            | AuthError::ScreenPinRefused(_) => Self {
                status: StatusCode::BAD_REQUEST,
                code,
                message: err.to_string(),
                retry_after_secs: None,
            },
            // The exact reason is for the audit log: it would tell an attacker which check to beat.
            AuthError::OAuthVerificationFailed(_) => Self {
                status: StatusCode::UNAUTHORIZED,
                code,
                message: "sign-in through the external provider was not confirmed".to_owned(),
                retry_after_secs: None,
            },
            AuthError::OAuthUpstreamError(_) => Self {
                status: StatusCode::BAD_GATEWAY,
                code,
                message: "upstream identity provider unavailable".to_owned(),
                retry_after_secs: None,
            },
            AuthError::PasswordCheckUnavailable(_) => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code,
                message: "the password could not be checked and was not saved; try again in a few minutes"
                    .to_owned(),
                retry_after_secs: None,
            },
            AuthError::Busy => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code,
                message: err.to_string(),
                retry_after_secs: Some(1),
            },
            AuthError::PasswordQueueFull { retry_after_secs } => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code,
                message: err.to_string(),
                retry_after_secs: Some(*retry_after_secs),
            },
            AuthError::StoreUnavailable(_) | AuthError::NoSigningKey => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code,
                message: "authentication backend temporarily unavailable".to_owned(),
                retry_after_secs: None,
            },
            AuthError::PasswordHashFailed(_)
            | AuthError::WeakPasswordHash(_)
            | AuthError::InvalidCookie(_)
            | AuthError::InvalidTotpConfig(_)
            | AuthError::KeyRotationMismatch(_)
            | AuthError::Serialization(_)
            | AuthError::SealingError(_)
            | _ => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code,
                message: "internal authentication error".to_owned(),
                retry_after_secs: None,
            },
        }
    }
}

const fn denied_status(answer: DenialAnswer) -> StatusCode {
    match answer {
        DenialAnswer::PlaceNotFound => StatusCode::NOT_FOUND,
        _ => StatusCode::FORBIDDEN,
    }
}

fn work_status(answer: &RejectionAnswer) -> StatusCode {
    match answer {
        RejectionAnswer::AccessDenied { answer } => denied_status(*answer),
        RejectionAnswer::DelegationInactive
        | RejectionAnswer::ConfirmationRequired { .. }
        | RejectionAnswer::NotForAgents => StatusCode::FORBIDDEN,
        RejectionAnswer::StaleParent { .. }
        | RejectionAnswer::CommandConflict
        | RejectionAnswer::AgentUnavailable
        | RejectionAnswer::ChainDiffers { .. } => StatusCode::CONFLICT,
        RejectionAnswer::DelegationNotFound => StatusCode::NOT_FOUND,
        RejectionAnswer::TermInPast
        | RejectionAnswer::NothingDelegated
        | RejectionAnswer::UnknownPermissions { .. } => StatusCode::BAD_REQUEST,
        RejectionAnswer::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl fmt::Display for HttpAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.code)
    }
}

impl std::error::Error for HttpAuthError {}

impl IntoResponse for HttpAuthError {
    fn into_response(self) -> Response {
        let body = ErrorResponse {
            error: self.code.to_owned(),
            message: self.message,
        };
        let mut resp = (self.status, Json(body)).into_response();
        resp.extensions_mut().insert(ErrorCode(self.code));
        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        if self.status == StatusCode::UNAUTHORIZED
            && self.code == AuthError::InvalidDpopProof.code()
        {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("DPoP error=\"invalid_dpop_proof\""),
            );
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::error::Error;
    use std::path::Path;

    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use chrono::Utc;
    use oxi_auth_core::AuthError;
    use oxi_auth_core::access_key::KeyChangeError;
    use oxi_auth_core::code::Code;
    use oxi_auth_core::consent;
    use oxi_auth_core::contact::ContactError;
    use oxi_auth_core::delegation::RejectionAnswer;
    use oxi_auth_core::erasure::{
        LineError, NotFinished, NotYet, OrderError, ReplayStop, RequestRefusal, StageError,
    };
    use oxi_auth_core::merge::{
        ConfirmFrom, MergeError, Refusal as MergeRefusal, RefusalCause, Strength,
    };
    use oxi_auth_core::rights::{
        DenialAnswer, DenialCause, MembershipStatus, Performer, PersonStatus, Refusal,
    };
    use oxi_auth_core::screen_pin::PinRefusal;
    use oxi_auth_core::sign_in::PlaceError;
    use oxi_auth_core::weak_password::SimplePasswordReason;
    use oxi_auth_verify::{KeysUnavailable, TokenRejection, VerifyError};
    use uuid::Uuid;

    use super::{HttpAuthError, denied_status, work_status};
    use crate::events::ErrorCode;

    const CANARY: &str = "CANARY_PG_23505_10.0.0.9_KID_SECRET";

    #[test]
    fn internal_and_verification_errors_never_leak_canary_and_use_expected_status() {
        let scrubbed_cases: Vec<(AuthError, StatusCode, &str)> = vec![
            (
                AuthError::NotFound(CANARY.to_owned()),
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                AuthError::Conflict(CANARY.to_owned()),
                StatusCode::CONFLICT,
                "conflict",
            ),
            (
                AuthError::InvalidToken(CANARY.to_owned()),
                StatusCode::UNAUTHORIZED,
                "invalid_token",
            ),
            (
                AuthError::InvalidClaims(CANARY.to_owned()),
                StatusCode::UNAUTHORIZED,
                "invalid_claims",
            ),
            (
                AuthError::PasskeyError(CANARY.to_owned()),
                StatusCode::UNAUTHORIZED,
                "passkey_error",
            ),
            (
                AuthError::TelegramAuthFailed(CANARY.to_owned()),
                StatusCode::UNAUTHORIZED,
                "telegram_auth_failed",
            ),
            (
                AuthError::InvalidConfig(CANARY.to_owned()),
                StatusCode::BAD_REQUEST,
                "invalid_config",
            ),
            (
                AuthError::LegalHoldActive(CANARY.to_owned()),
                StatusCode::CONFLICT,
                "legal_hold_active",
            ),
            (
                AuthError::OAuthVerificationFailed("id_token_signature_invalid"),
                StatusCode::UNAUTHORIZED,
                "oauth_verification_failed",
            ),
            (
                AuthError::OAuthUpstreamError("jwks_unreachable"),
                StatusCode::BAD_GATEWAY,
                "oauth_upstream_error",
            ),
            (
                AuthError::PasswordCheckUnavailable(CANARY.to_owned()),
                StatusCode::SERVICE_UNAVAILABLE,
                "password_check_unavailable",
            ),
            (
                AuthError::StoreUnavailable(CANARY.to_owned()),
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
            ),
            (
                AuthError::NoSigningKey,
                StatusCode::SERVICE_UNAVAILABLE,
                "no_signing_key",
            ),
            (
                AuthError::PasswordHashFailed(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "password_hash_failed",
            ),
            (
                AuthError::WeakPasswordHash(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "weak_password_hash",
            ),
            (
                AuthError::InvalidCookie(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_cookie",
            ),
            (
                AuthError::InvalidTotpConfig(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_totp_config",
            ),
            (
                AuthError::KeyRotationMismatch(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "key_rotation_mismatch",
            ),
            (
                AuthError::Serialization(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_error",
            ),
            (
                AuthError::SealingError(CANARY.to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "sealing_error",
            ),
            (
                AuthError::InvalidContact(ContactError::StoredKeyMalformed),
                StatusCode::INTERNAL_SERVER_ERROR,
                "contact_stored_key_malformed",
            ),
            (
                AuthError::InvalidContact(ContactError::StoredKeyOutdated),
                StatusCode::INTERNAL_SERVER_ERROR,
                "contact_stored_key_outdated",
            ),
            (
                AuthError::ConsentRefused(consent::Refusal::PendingTerm),
                StatusCode::INTERNAL_SERVER_ERROR,
                "consent_pending_term",
            ),
            (
                AuthError::ErasureStopped(ReplayStop::Unreadable {
                    place: CANARY.to_owned(),
                    why: LineError::Damaged(CANARY.to_owned()),
                }),
                StatusCode::SERVICE_UNAVAILABLE,
                "erasure_replay_stopped",
            ),
            (
                AuthError::NotMerged(Box::new(MergeError::RuleFailed {
                    error: CANARY.to_owned(),
                })),
                StatusCode::SERVICE_UNAVAILABLE,
                "merge_rule_failed",
            ),
        ];

        for (err, expected_status, expected_code) in scrubbed_cases {
            let http = HttpAuthError::from(err);
            assert_eq!(http.status, expected_status, "code={expected_code}");
            assert_eq!(http.code, expected_code);
            assert!(
                !http.message.contains(CANARY),
                "canary leaked for {expected_code}: {}",
                http.message
            );
            assert!(
                !http.message.contains("id_token_signature_invalid")
                    && !http.message.contains("jwks_unreachable"),
                "internal OAuth reason leaked for {expected_code}: {}",
                http.message
            );
            let resp = http.into_response();
            assert_eq!(resp.status(), expected_status);
            assert_eq!(
                resp.extensions().get::<ErrorCode>().map(|c| c.0),
                Some(expected_code)
            );
        }
    }

    #[test]
    fn retry_after_header_matches_retryable_errors() {
        for (err, expected_status, expected_retry) in [
            (
                AuthError::RateLimited {
                    retry_after_secs: 42,
                },
                StatusCode::TOO_MANY_REQUESTS,
                "42",
            ),
            (
                AuthError::ScreenPinPaused {
                    attempts_left: 5,
                    retry_after_secs: 30,
                },
                StatusCode::TOO_MANY_REQUESTS,
                "30",
            ),
            (AuthError::Busy, StatusCode::SERVICE_UNAVAILABLE, "1"),
            (
                AuthError::PasswordQueueFull {
                    retry_after_secs: 7,
                },
                StatusCode::SERVICE_UNAVAILABLE,
                "7",
            ),
        ] {
            let resp = HttpAuthError::from(err).into_response();
            assert_eq!(resp.status(), expected_status);
            assert_eq!(
                resp.headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_retry)
            );
        }
    }

    fn all_domain_http_codes() -> BTreeMap<String, BTreeSet<u16>> {
        let mut out: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
        let mut record = |code: &str, status: StatusCode| {
            out.entry(code.to_owned())
                .or_default()
                .insert(status.as_u16());
        };

        let sample_uuid = Uuid::nil();
        let sample_code = Code::new("policy_reason").unwrap();
        let direct_auth_errors = [
            AuthError::InvalidConfig("x".to_owned()),
            AuthError::InvalidPasswordInput("x".to_owned()),
            AuthError::PasswordPolicyViolation("x".to_owned()),
            AuthError::PasswordBreached,
            AuthError::PasswordCheckUnavailable("x".to_owned()),
            AuthError::PasswordHashFailed("x".to_owned()),
            AuthError::WeakPasswordHash("x".to_owned()),
            AuthError::InvalidCredentials,
            AuthError::TokenRefused { reason: "expired" },
            AuthError::KeyRotationMismatch("x".to_owned()),
            AuthError::InvalidToken("x".to_owned()),
            AuthError::InvalidClaims("x".to_owned()),
            AuthError::InvalidSession,
            AuthError::SessionRevoked,
            AuthError::SessionLocked,
            AuthError::StepUpRequired,
            AuthError::InteractivePrincipalRequired,
            AuthError::InvalidCookie("x".to_owned()),
            AuthError::CsrfValidationFailed,
            AuthError::ChallengeRequired,
            AuthError::InvalidDpopProof,
            AuthError::KeyRefused,
            AuthError::KeyNotChanged(KeyChangeError::HolderDisabled),
            AuthError::MixedCredentialsRejected,
            AuthError::SealingError("x".to_owned()),
            AuthError::InvalidTotpConfig("x".to_owned()),
            AuthError::InvalidTotpCode,
            AuthError::TotpReplayDetected,
            AuthError::PendingFactorExpired,
            AuthError::InvalidRecoveryCode,
            AuthError::InvalidMfaChallenge,
            AuthError::InvalidEmailOtp,
            AuthError::EmailOtpNotMfa,
            AuthError::PasskeyError("x".to_owned()),
            AuthError::OAuthError("x".to_owned()),
            AuthError::OAuthVerificationFailed("reason"),
            AuthError::OAuthUpstreamError("reason"),
            AuthError::PkceViolation("x".to_owned()),
            AuthError::InvalidOAuthState,
            AuthError::IdentityAlreadyLinked,
            AuthError::ExistingAccount,
            AuthError::MembershipRequired,
            AuthError::AddressNotProved,
            AuthError::WayTurnedOff,
            AuthError::NotFromTrustedPlace,
            AuthError::WrongScreenPin { attempts_left: 2 },
            AuthError::ScreenPinWarning { attempts_left: 2 },
            AuthError::ScreenPinPaused {
                attempts_left: 5,
                retry_after_secs: 30,
            },
            AuthError::ScreenPinNotSet,
            AuthError::InvalidRecoveryToken,
            AuthError::RecoveryPending,
            AuthError::TakesPartElsewhere,
            AuthError::AddressUnknown,
            AuthError::NameUnknown,
            AuthError::AddressesByEmployeeOnly,
            AuthError::ContactTaken,
            AuthError::InvalidName,
            AuthError::UnknownSite,
            AuthError::LastAuthMethodGuard,
            AuthError::TelegramAuthFailed("x".to_owned()),
            AuthError::TelegramReplayDetected,
            AuthError::InsufficientScope("s".to_owned()),
            AuthError::AccessDenied("x".to_owned()),
            AuthError::LastOwnerGuard,
            AuthError::TenantIsolationViolation,
            AuthError::LegalHoldActive("x".to_owned()),
            AuthError::Conflict("x".to_owned()),
            AuthError::NotFound("x".to_owned()),
            AuthError::RateLimited {
                retry_after_secs: 1,
            },
            AuthError::NoSigningKey,
            AuthError::DeviceConfirmationRequired,
            AuthError::SecondFactorLocked,
            AuthError::Busy,
            AuthError::PasswordQueueFull {
                retry_after_secs: 1,
            },
            AuthError::StoreUnavailable("x".to_owned()),
            AuthError::Serialization("x".to_owned()),
        ];
        for err in direct_auth_errors {
            let http = HttpAuthError::from(err);
            record(http.code, http.status);
        }

        for reason in [
            SimplePasswordReason::CommonWord,
            SimplePasswordReason::KeyboardRow,
            SimplePasswordReason::Sequence,
            SimplePasswordReason::Repetition,
            SimplePasswordReason::Digits,
            SimplePasswordReason::AccountOrService,
        ] {
            let http = HttpAuthError::from(AuthError::PasswordTooSimple(reason));
            record(http.code, http.status);
        }

        for err in [
            ContactError::Empty,
            ContactError::TooLong,
            ContactError::ControlCharacter,
            ContactError::EmailMissingAt,
            ContactError::EmailNameNotLatin,
            ContactError::EmailNameQuoted,
            ContactError::EmailNameInvalid,
            ContactError::EmailDomainInvalid,
            ContactError::PhoneLetters,
            ContactError::PhoneExtension,
            ContactError::PhoneCharacter,
            ContactError::PhoneTooShort,
            ContactError::PhoneTooLong,
            ContactError::PhoneWrongLength,
            ContactError::PhoneCountryCode,
            ContactError::PhoneNotAssigned,
            ContactError::UnknownCountry,
            ContactError::StoredKeyMalformed,
            ContactError::StoredKeyOutdated,
        ] {
            let http = HttpAuthError::from(AuthError::InvalidContact(err));
            record(http.code, http.status);
        }

        for answer in [
            DenialAnswer::PlaceNotFound,
            DenialAnswer::AccountInactive,
            DenialAnswer::DelegationInactive,
            DenialAnswer::PlaceClosed,
            DenialAnswer::PermissionMissing,
            DenialAnswer::ConfirmationRequired,
            DenialAnswer::SubjectRefused,
        ] {
            record(answer.code(), denied_status(answer));
        }

        for refusal in [
            Refusal::ActorInactive,
            Refusal::OwnRights,
            Refusal::OwnRole { role: sample_uuid },
            Refusal::OnlyOwner,
            Refusal::LastOwner,
            Refusal::OwnerOnlyAtRoot,
            Refusal::OwnerHasDeny { row: sample_uuid },
            Refusal::OwnerRoleHasNoList,
            Refusal::DenyOnlyAtRoot {
                permission: "p".to_owned(),
            },
            Refusal::UnknownPermissions {
                permissions: vec!["p".to_owned()],
            },
            Refusal::Exceeds {
                person: sample_uuid,
                place: sample_uuid,
                permissions: vec!["p".to_owned()],
            },
            Refusal::PlaceNotFound { place: sample_uuid },
            Refusal::RootDoesNotMove,
            Refusal::PlaceUnderItself,
            Refusal::DifferentPeople,
            Refusal::TooManyWearers { limit: 1000 },
        ] {
            let http = HttpAuthError::from(AuthError::Refused(refusal));
            record(http.code, http.status);
        }

        for refusal in [
            consent::Refusal::NoSuchVersion,
            consent::Refusal::NoSuchText,
            consent::Refusal::OutdatedVersion { current: 2 },
            consent::Refusal::RequestTaken,
            consent::Refusal::RepresentationEnded,
            consent::Refusal::OwnRepresentative,
            consent::Refusal::RepresentativeWithoutAccount,
            consent::Refusal::WithdrawalNotNow {
                reason: sample_code,
            },
            consent::Refusal::NothingPending,
            consent::Refusal::PendingTerm,
            consent::Refusal::TooManyPending,
            consent::Refusal::ClockBehind { until: Utc::now() },
        ] {
            let http = HttpAuthError::from(AuthError::ConsentRefused(refusal));
            record(http.code, http.status);
        }

        for refusal in [PinRefusal::Length(6), PinRefusal::TooSimple] {
            let http = HttpAuthError::from(AuthError::ScreenPinRefused(refusal));
            record(http.code, http.status);
        }

        for place_err in [
            PlaceError::NotANetwork,
            PlaceError::BitsAfterMask,
            PlaceError::TooWide(16),
            PlaceError::LocksOutTheAuthor,
        ] {
            let http = HttpAuthError::from(AuthError::TrustedPlaceRefused(place_err));
            record(http.code, http.status);
        }

        for refusal in [
            RequestRefusal::Joined,
            RequestRefusal::AlreadyErased,
            RequestRefusal::AlreadyAsked,
            RequestRefusal::LastOwner {
                organizations: vec![sample_uuid],
            },
            RequestRefusal::NeedsConfirmation,
            RequestRefusal::GraceBeyondTerm,
            RequestRefusal::ReturnBeforeRequest,
        ] {
            let http = HttpAuthError::from(AuthError::ErasureRefused(refusal));
            record(http.code, http.status);
        }

        for stage_err in [
            StageError::TooLate,
            StageError::Over,
            StageError::NoSuchHold,
            StageError::NeedsConfirmation,
            StageError::AnotherRestore,
            StageError::NotSent,
            StageError::OnlyOperator,
            StageError::OwnHold,
            StageError::DateNotAllowed,
        ] {
            let http = HttpAuthError::from(AuthError::ErasureStage(stage_err));
            record(http.code, http.status);
        }

        for not_yet in [
            NotYet::CanComeBack { until: Utc::now() },
            NotYet::Held {
                holds: vec![sample_uuid],
            },
            NotYet::HoldsNotConfirmed {
                recovery: sample_uuid,
            },
            NotYet::Joined { kept: sample_uuid },
            NotYet::NumbersMissing {
                person: sample_uuid,
            },
            NotYet::NotWaiting,
        ] {
            let http = HttpAuthError::from(AuthError::ErasureNotYet(not_yet));
            record(http.code, http.status);
        }

        for not_finished in [
            NotFinished::NotErasing,
            NotFinished::NoSteps,
            NotFinished::Steps(Vec::new()),
        ] {
            let http = HttpAuthError::from(AuthError::ErasureNotFinished(not_finished));
            record(http.code, http.status);
        }

        for stop in [
            ReplayStop::Unreadable {
                place: "lines/0".to_owned(),
                why: LineError::Damaged("bad".to_owned()),
            },
            ReplayStop::TooShort {
                complete_since: Utc::now(),
                copy_made_at: Utc::now(),
            },
            ReplayStop::TwoLines {
                erasure: sample_uuid,
            },
        ] {
            let http = HttpAuthError::from(AuthError::ErasureStopped(stop));
            record(http.code, http.status);
        }

        for order_err in [OrderError::AnotherErasure, OrderError::NotNow] {
            let http = HttpAuthError::from(AuthError::ErasureStepOrder(order_err));
            record(http.code, http.status);
        }

        for cause in [
            RefusalCause::OwnRecord,
            RefusalCause::AdministratorNeeded,
            RefusalCause::ProofMissing {
                record: sample_uuid,
            },
            RefusalCause::WeakerSignIn {
                kept: Strength::OneStep,
                gone: Strength::Strong,
            },
            RefusalCause::EntranceNotProven {
                entrance: sample_uuid,
            },
            RefusalCause::OwnerHasDeny {
                organization: sample_uuid,
                row: sample_uuid,
            },
            RefusalCause::TooLarge {
                rows: 1001,
                most: 1000,
            },
            RefusalCause::SameRecord,
            RefusalCause::Expired { until: Utc::now() },
            RefusalCause::LaterMerge { merge: sample_uuid },
            RefusalCause::AlreadyUndone,
            RefusalCause::UnknownFormat { format: 99 },
        ] {
            let http = HttpAuthError::from(AuthError::NotMerged(Box::new(MergeError::Refused(
                MergeRefusal::from(cause),
            ))));
            record(http.code, http.status);
        }

        for merge_err in [
            MergeError::Outdated,
            MergeError::NeedsConfirmation(ConfirmFrom::Kept),
            MergeError::RefusedByRule {
                rule: "r".to_owned(),
                reason: "x".to_owned(),
            },
            MergeError::RuleFailed {
                error: "e".to_owned(),
            },
        ] {
            let http = HttpAuthError::from(AuthError::NotMerged(Box::new(merge_err)));
            record(http.code, http.status);
        }

        for answer in [
            RejectionAnswer::DelegationInactive,
            RejectionAnswer::AccessDenied {
                answer: DenialAnswer::PermissionMissing,
            },
            RejectionAnswer::StaleParent { last: None },
            RejectionAnswer::CommandConflict,
            RejectionAnswer::AgentUnavailable,
            RejectionAnswer::TermInPast,
            RejectionAnswer::NothingDelegated,
            RejectionAnswer::UnknownPermissions {
                permissions: vec!["p".to_owned()],
            },
            RejectionAnswer::ConfirmationRequired {
                permissions: vec!["p".to_owned()],
            },
            RejectionAnswer::DelegationNotFound,
            RejectionAnswer::NotForAgents,
            RejectionAnswer::ChainDiffers { last: None },
            RejectionAnswer::Internal,
        ] {
            record(answer.code(), work_status(&answer));
        }

        for rejection in [
            TokenRejection::MissingCredentials,
            TokenRejection::NotBearer,
            TokenRejection::Token(VerifyError::DpopBound),
            TokenRejection::Token(VerifyError::KeysUnavailable(KeysUnavailable)),
        ] {
            let http = HttpAuthError::from(rejection);
            record(http.code, http.status);
        }

        // Direct handler and middleware codes constructed via HttpAuthError helpers.
        for (code, status) in [
            ("address_proof_required", StatusCode::FORBIDDEN),
            ("browser_is_not_an_app", StatusCode::BAD_REQUEST),
            ("cross_site_request", StatusCode::FORBIDDEN),
            ("delegation_required", StatusCode::BAD_REQUEST),
            ("invalid_config", StatusCode::INTERNAL_SERVER_ERROR),
            ("invalid_header", StatusCode::BAD_REQUEST),
            ("invalid_key", StatusCode::BAD_REQUEST),
            ("invalid_questions", StatusCode::BAD_REQUEST),
            ("invalid_request", StatusCode::BAD_REQUEST),
            ("invalid_tenant_header", StatusCode::BAD_REQUEST),
            ("missing_credentials", StatusCode::UNAUTHORIZED),
            ("missing_mfa_factor", StatusCode::BAD_REQUEST),
            ("missing_subject_token", StatusCode::BAD_REQUEST),
            ("no_confirmation_address", StatusCode::CONFLICT),
            ("oauth_link_mismatch", StatusCode::FORBIDDEN),
            ("purpose_not_allowed", StatusCode::BAD_REQUEST),
            ("screen_pin_not_set", StatusCode::CONFLICT),
            ("service_required", StatusCode::FORBIDDEN),
            ("session_not_locked", StatusCode::CONFLICT),
            ("token_refused", StatusCode::FORBIDDEN),
        ] {
            record(code, status);
        }

        out
    }

    #[test]
    fn refusals_doc_matches_all_http_error_codes_and_statuses() {
        let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/refusals.md");
        let doc = std::fs::read_to_string(&doc_path).unwrap();

        assert!(
            !doc.contains('\u{2014}') && !doc.contains('\u{2013}'),
            "docs/refusals.md must not contain em-dashes or en-dashes"
        );

        let mut documented: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
        let mut in_audit_section = false;
        for line in doc.lines() {
            if line.starts_with("## ") {
                in_audit_section = line.trim() == "## In the audit log";
                continue;
            }
            if in_audit_section || !line.starts_with("| ") {
                continue;
            }
            let cols: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            if cols.len() < 3 || cols[0] == "Status" || cols[0].starts_with("---") {
                continue;
            }
            let statuses: Vec<u16> = cols[0]
                .split(',')
                .map(|s| s.trim().parse::<u16>().unwrap())
                .collect();
            for raw_code in cols[1].split(',') {
                let code = raw_code.trim().trim_matches('`');
                assert!(!code.is_empty(), "empty code in line: {line}");
                for status in &statuses {
                    documented
                        .entry(code.to_owned())
                        .or_default()
                        .insert(*status);
                }
            }
        }

        let actual = all_domain_http_codes();
        for (code, statuses) in &actual {
            let doc_statuses = documented.get(code).unwrap_or_else(|| {
                panic!("HTTP error code `{code}` ({statuses:?}) is missing from docs/refusals.md")
            });
            assert_eq!(
                doc_statuses, statuses,
                "status mismatch in docs/refusals.md for `{code}`"
            );
        }
        for code in documented.keys() {
            assert!(
                actual.contains_key(code),
                "docs/refusals.md lists unknown or stale HTTP error code `{code}`"
            );
        }

        // Also verify every `DenialCause` audit reason is documented in `## In the audit log`.
        let mut documented_causes: BTreeSet<String> = BTreeSet::new();
        let mut in_audit = false;
        for line in doc.lines() {
            if line.starts_with("## ") {
                in_audit = line.trim() == "## In the audit log";
                continue;
            }
            if !in_audit || !line.starts_with("| ") {
                continue;
            }
            let cols: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            if cols.len() < 2 || cols[0] == "`reason`" || cols[0].starts_with("---") {
                continue;
            }
            for raw in cols[0].split(',') {
                let code = raw.trim().trim_matches('`');
                assert!(!code.is_empty(), "empty audit reason in line: {line}");
                documented_causes.insert(code.to_owned());
            }
        }
        let sample_uuid = Uuid::nil();
        let expected_causes: BTreeSet<String> = [
            DenialCause::UnknownPermission {
                permission: "p".to_owned(),
            },
            DenialCause::UnknownPlace { place: sample_uuid },
            DenialCause::OtherOrganization { place: sample_uuid },
            DenialCause::NotMember {
                status: MembershipStatus::Active,
            },
            DenialCause::PersonInactive {
                status: PersonStatus::Blocked,
            },
            DenialCause::MembershipInactive {
                status: MembershipStatus::Suspended,
            },
            DenialCause::DelegationInactive {
                delegation: sample_uuid,
            },
            DenialCause::PlaceClosed { place: sample_uuid },
            DenialCause::NotForPerformer {
                performer: Performer::Agent,
            },
            DenialCause::NotDelegated {
                delegation: sample_uuid,
                permission: "p".to_owned(),
            },
            DenialCause::Forbidden {
                row: sample_uuid,
                denied: "p".to_owned(),
            },
            DenialCause::NotGranted {
                permission: "p".to_owned(),
            },
            DenialCause::ConfirmationRequired {
                permission: "p".to_owned(),
            },
            DenialCause::RefusedByRule {
                rule: "r".to_owned(),
                reason: "x".to_owned(),
            },
            DenialCause::RuleFailed {
                error: "e".to_owned(),
            },
        ]
        .into_iter()
        .map(|cause| cause.code().to_owned())
        .collect();
        assert_eq!(
            documented_causes, expected_causes,
            "audit reasons in docs/refusals.md do not match DenialCause"
        );
    }

    #[test]
    fn direct_http_auth_error_literals_in_axum_are_documented() {
        fn collect_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect_rs(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rs(&src_dir, &mut files);

        let actual = all_domain_http_codes();
        let helpers = [
            ("HttpAuthError::bad_request(", StatusCode::BAD_REQUEST),
            ("HttpAuthError::unauthorized(", StatusCode::UNAUTHORIZED),
            ("HttpAuthError::forbidden(", StatusCode::FORBIDDEN),
            ("HttpAuthError::conflict(", StatusCode::CONFLICT),
            (
                "HttpAuthError::service_unavailable(",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ];
        let mut checked_literals = 0usize;
        for path in files {
            if path.ends_with("src/error.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (helper, status) in helpers {
                for (idx, _) in text.match_indices(helper) {
                    let rest = text[idx + helper.len()..].trim_start();
                    if let Some(after_quote) = rest.strip_prefix('"')
                        && let Some(code) = after_quote.split('"').next()
                    {
                        checked_literals += 1;
                        let statuses = actual.get(code).unwrap_or_else(|| {
                            panic!(
                                "{}: direct HttpAuthError code `{code}` is not covered by error code contract tests and docs/refusals.md",
                                path.display()
                            )
                        });
                        assert!(
                            statuses.contains(&status.as_u16()),
                            "{}: direct HttpAuthError code `{code}` uses status {}, expected one of {statuses:?}",
                            path.display(),
                            status.as_u16()
                        );
                    }
                }
            }
        }
        assert!(
            checked_literals >= 10,
            "expected at least 10 direct HttpAuthError literals, saw {checked_literals}"
        );
    }

    #[test]
    fn display_prints_only_status_and_code_without_message_or_pii() {
        let err = HttpAuthError::forbidden(
            "permission_missing",
            "sensitive detail for marker@auth.test",
        );
        let rendered = err.to_string();
        assert_eq!(rendered, "403 permission_missing");
        assert!(!rendered.contains("sensitive"));
        assert!(!rendered.contains("marker@auth.test"));
    }

    #[test]
    fn invalid_dpop_proof_emits_rfc9449_www_authenticate_header() {
        let resp = HttpAuthError::from(AuthError::InvalidDpopProof).into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("DPoP error=\"invalid_dpop_proof\"")
        );

        for non_dpop in [
            AuthError::InvalidCredentials,
            AuthError::InvalidToken("bad".to_owned()),
            AuthError::InvalidSession,
            AuthError::ChallengeRequired,
        ] {
            let resp = HttpAuthError::from(non_dpop).into_response();
            assert!(
                resp.headers()
                    .get(axum::http::header::WWW_AUTHENTICATE)
                    .is_none(),
                "non-DPoP error must not emit DPoP WWW-Authenticate header"
            );
        }
    }

    #[test]
    fn implements_std_error_for_question_mark_ergonomics() {
        fn fallible() -> Result<(), Box<dyn Error + Send + Sync>> {
            Err(HttpAuthError::unauthorized(
                "invalid_token",
                "hidden detail",
            ))?;
            Ok(())
        }

        let err = fallible().unwrap_err();
        assert_eq!(err.to_string(), "401 invalid_token");
        assert!(err.source().is_none());
    }
}
