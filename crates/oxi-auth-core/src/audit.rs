use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

mod entry;

pub use entry::{
    ActionCode, AuditAbout, AuditActor, AuditCode, AuditCursor, AuditEntry, AuditError, AuditQuery,
    AuditRecord, AuditResult, AuditSubject, Authorship, Detail, MAX_AUDIT_TIMESTAMP_MICROS,
    MIN_AUDIT_TIMESTAMP_MICROS, is_valid_audit_timestamp,
};

const REDACTED_MARKER: &str = "[REDACTED]";

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "private",
    "seed",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "code_verifier",
    "init_data",
    "recovery_code",
    "totp_code",
    "pin",
    "hash",
    "telegram_id",
    "email",
    "phone",
    "iin",
    "snils",
    "inn",
    "passport",
];

const SENSITIVE_VALUE_PREFIXES: &[&str] = &[
    "oxi_rt_",
    "oxi_live_",
    "oxi_test_",
    "oxi_agent_",
    "oxi_service_",
    "oxi_operator_",
    "v4.public.",
    "v4.local.",
    "$argon2",
    "$2a$",
    "$2b$",
    "Bearer ",
    "otpauth://",
    "-----BEGIN ",
];

/// Security-relevant authentication audit event types stored ONLY in the protected project-local audit store.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum AuthAuditAction {
    UserBootstrapped,
    LoginSucceeded,
    LoginFailed,
    SessionCreated,
    RefreshTokenReused,
    SessionRevoked,
    AllSessionsRevoked,
    TotpPendingStaged,
    TotpConfirmed,
    TotpVerified,
    TotpFailed,
    TotpRemoved,
    MfaChallengeIssued,
    MfaEnrollmentRequired,
    MfaLockedOut,
    MfaCompleted,
    RecoveryCodeConsumed,
    EmailOtpIssued,
    EmailOtpVerified,
    PhoneCodeIssued,
    PhoneCodeVerified,
    PasskeyRegistered,
    PasskeyAuthenticated,
    PasskeyRemoved,
    #[serde(rename = "oauth_started")]
    OAuthStarted,
    #[serde(rename = "oauth_callback_succeeded")]
    OAuthCallbackSucceeded,
    #[serde(rename = "oauth_callback_failed")]
    OAuthCallbackFailed,
    ExternalIdentityLinked,
    ExternalIdentityUnlinked,
    ExternalIdentityUnlinkScheduled,
    ExternalIdentityUnlinkCancelled,
    TelegramAuthSucceeded,
    TelegramAuthFailed,
    M2mTokenIssued,
    MembershipUpdated,
    ErasureRequested,
    ErasureCancelled,
    ErasureCompleted,
    PersonalDataExported,
    /// An open invitation was renewed with a new token and deadline.
    InvitationRenewed,
    /// An open invitation was revoked before acceptance.
    InvitationRevoked,
    /// Somebody accepted an invitation and joined the organization.
    InvitationAccepted,
    /// Somebody came in by an invitation whose author could no longer give the role.
    InvitationRoleRefused,
    /// An employee started onboarding a person at the counter.
    MemberOnboarded,
    /// An employee signed a member out of this organization.
    MemberSignedOut,
    /// An employee started replacing a lost contact of a member.
    ContactReplacementStarted,
    RoleCreated,
    RoleEdited,
    RoleRetired,
    RoleAssigned,
    RoleRevoked,
    PersonalPermissionSet,
    PersonalPermissionLifted,
    MemberSuspended,
    MemberResumed,
    MemberEnded,
    InvitationCreated,
    PlaceMoved,
    PlaceSuspended,
    PlaceResumed,
    RightsChangeRefused,
    OwnershipGiven,
    AccessDenied,
    /// More refusals of one caller within a minute than are written one by one. `count` says how
    /// many.
    RefusalsCounted,
    RateLimited,
    /// Our own key got to a project, was replaced, or was taken back. What is done with it is not
    /// written here, see [`Authorship`].
    OperatorKeyIssued,
    OperatorKeyReplaced,
    OperatorKeyRevoked,
    AgentKeyIssued,
    AgentKeyReplaced,
    AgentKeyRevoked,
    ServiceKeyIssued,
    ServiceKeyReplaced,
    ServiceKeyRevoked,
    ServiceAdded,
    ServiceSwitchedOn,
    ServiceSwitchedOff,
    /// The last allowed failure in a row from unknown devices: they are closed until the person
    /// confirms a device by email. The person should be warned.
    UnknownDevicesClosed,
    DeviceConfirmed,
    ContactProved,
    ContactRemoved,
    ContactRemovalScheduled,
    ContactRemovalCancelled,
    /// A new password after a code by email.
    PasswordReset,
    /// Somebody has put a new address or phone number in place of a lost one.
    ContactReplaced,
    /// Somebody of the organization has made sure that it was the person who recovered the account.
    RecoveryConfirmed,
    /// Two records of one person became one, or are two again. Every organization where the joined
    /// record took part has its own entry.
    MemberRecordsJoined,
    MemberRecordsSeparated,
    ScreenPinSet,
    ScreenPinRemoved,
    TrustedNetworkAdded,
    TrustedNetworkRevoked,
    TrustedComputerAdded,
    TrustedComputerRevoked,
    MemberTrustedPlaceUpdated,
    /// Unknown devices were reopened for the second factor by an employee or server command.
    SecondFactorReopened,
    /// A recent second factor (TOTP or passkey) was removed during account recovery.
    SecondFactorRemoved,
    ScreenPinFailed,
    /// Created or changed by an import from an older system.
    PersonImported,
    /// Opened by exchanging a verified session token from an older system.
    SessionExchanged,
    AgentAdded,
    AgentDisabled,
    AgentEnabled,
    /// A person handed work to an agent.
    WorkDelegated,
    /// Taken back by a command. An end that follows from a suspension is told by the suspension.
    DelegationRevoked,
    ResultAccepted,
}

impl AuthAuditAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserBootstrapped => "user_bootstrapped",
            Self::LoginSucceeded => "login_succeeded",
            Self::LoginFailed => "login_failed",
            Self::SessionCreated => "session_created",
            Self::RefreshTokenReused => "refresh_token_reused",
            Self::SessionRevoked => "session_revoked",
            Self::AllSessionsRevoked => "all_sessions_revoked",
            Self::TotpPendingStaged => "totp_pending_staged",
            Self::TotpConfirmed => "totp_confirmed",
            Self::TotpVerified => "totp_verified",
            Self::TotpFailed => "totp_failed",
            Self::TotpRemoved => "totp_removed",
            Self::MfaChallengeIssued => "mfa_challenge_issued",
            Self::MfaEnrollmentRequired => "mfa_enrollment_required",
            Self::MfaLockedOut => "mfa_locked_out",
            Self::MfaCompleted => "mfa_completed",
            Self::RecoveryCodeConsumed => "recovery_code_consumed",
            Self::EmailOtpIssued => "email_otp_issued",
            Self::EmailOtpVerified => "email_otp_verified",
            Self::PhoneCodeIssued => "phone_code_issued",
            Self::PhoneCodeVerified => "phone_code_verified",
            Self::PasskeyRegistered => "passkey_registered",
            Self::PasskeyAuthenticated => "passkey_authenticated",
            Self::PasskeyRemoved => "passkey_removed",
            Self::OAuthStarted => "oauth_started",
            Self::OAuthCallbackSucceeded => "oauth_callback_succeeded",
            Self::OAuthCallbackFailed => "oauth_callback_failed",
            Self::ExternalIdentityLinked => "external_identity_linked",
            Self::ExternalIdentityUnlinked => "external_identity_unlinked",
            Self::ExternalIdentityUnlinkScheduled => "external_identity_unlink_scheduled",
            Self::ExternalIdentityUnlinkCancelled => "external_identity_unlink_cancelled",
            Self::TelegramAuthSucceeded => "telegram_auth_succeeded",
            Self::TelegramAuthFailed => "telegram_auth_failed",
            Self::M2mTokenIssued => "m2m_token_issued",
            Self::MembershipUpdated => "membership_updated",
            Self::ErasureRequested => "erasure_requested",
            Self::ErasureCancelled => "erasure_cancelled",
            Self::ErasureCompleted => "erasure_completed",
            Self::PersonalDataExported => "personal_data_exported",
            Self::InvitationRenewed => "invitation_renewed",
            Self::InvitationRevoked => "invitation_revoked",
            Self::InvitationAccepted => "invitation_accepted",
            Self::InvitationRoleRefused => "invitation_role_refused",
            Self::MemberOnboarded => "member_onboarded",
            Self::MemberSignedOut => "member_signed_out",
            Self::ContactReplacementStarted => "contact_replacement_started",
            Self::RoleCreated => "role_created",
            Self::RoleEdited => "role_edited",
            Self::RoleRetired => "role_retired",
            Self::RoleAssigned => "role_assigned",
            Self::RoleRevoked => "role_revoked",
            Self::PersonalPermissionSet => "personal_permission_set",
            Self::PersonalPermissionLifted => "personal_permission_lifted",
            Self::MemberSuspended => "member_suspended",
            Self::MemberResumed => "member_resumed",
            Self::MemberEnded => "member_ended",
            Self::InvitationCreated => "invitation_created",
            Self::PlaceMoved => "place_moved",
            Self::PlaceSuspended => "place_suspended",
            Self::PlaceResumed => "place_resumed",
            Self::RightsChangeRefused => "rights_change_refused",
            Self::OwnershipGiven => "ownership_given",
            Self::AccessDenied => "access_denied",
            Self::RefusalsCounted => "refusals_counted",
            Self::RateLimited => "rate_limited",
            Self::OperatorKeyIssued => "operator_key_issued",
            Self::OperatorKeyReplaced => "operator_key_replaced",
            Self::OperatorKeyRevoked => "operator_key_revoked",
            Self::AgentKeyIssued => "agent_key_issued",
            Self::AgentKeyReplaced => "agent_key_replaced",
            Self::AgentKeyRevoked => "agent_key_revoked",
            Self::ServiceKeyIssued => "service_key_issued",
            Self::ServiceKeyReplaced => "service_key_replaced",
            Self::ServiceKeyRevoked => "service_key_revoked",
            Self::ServiceAdded => "service_added",
            Self::ServiceSwitchedOn => "service_switched_on",
            Self::ServiceSwitchedOff => "service_switched_off",
            Self::UnknownDevicesClosed => "unknown_devices_closed",
            Self::DeviceConfirmed => "device_confirmed",
            Self::ContactProved => "contact_proved",
            Self::ContactRemoved => "contact_removed",
            Self::ContactRemovalScheduled => "contact_removal_scheduled",
            Self::ContactRemovalCancelled => "contact_removal_cancelled",
            Self::PasswordReset => "password_reset",
            Self::ContactReplaced => "contact_replaced",
            Self::RecoveryConfirmed => "recovery_confirmed",
            Self::MemberRecordsJoined => "member_records_joined",
            Self::MemberRecordsSeparated => "member_records_separated",
            Self::ScreenPinSet => "screen_pin_set",
            Self::ScreenPinRemoved => "screen_pin_removed",
            Self::TrustedNetworkAdded => "trusted_network_added",
            Self::TrustedNetworkRevoked => "trusted_network_revoked",
            Self::TrustedComputerAdded => "trusted_computer_added",
            Self::TrustedComputerRevoked => "trusted_computer_revoked",
            Self::MemberTrustedPlaceUpdated => "member_trusted_place_updated",
            Self::SecondFactorReopened => "second_factor_reopened",
            Self::SecondFactorRemoved => "second_factor_removed",
            Self::ScreenPinFailed => "screen_pin_failed",
            Self::PersonImported => "person_imported",
            Self::SessionExchanged => "session_exchanged",
            Self::AgentAdded => "agent_added",
            Self::AgentDisabled => "agent_disabled",
            Self::AgentEnabled => "agent_enabled",
            Self::WorkDelegated => "work_delegated",
            Self::DelegationRevoked => "delegation_revoked",
            Self::ResultAccepted => "result_accepted",
        }
    }
}

/// Outcome category for an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
    SecurityAlert,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
            Self::SecurityAlert => "security_alert",
        }
    }
}

/// Protected project-local audit log record persisted exclusively in the tenant-scoped PG `audit_log` table.
///
/// MUST NEVER be emitted raw to technical logs, stdout/stderr, or cross-boundary OTLP collectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AuthAuditEvent {
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub action: AuthAuditAction,
    pub outcome: AuditOutcome,
    pub tenant_id: Uuid,
    pub actor_person_id: Option<Uuid>,
    pub session_id: Option<String>,
    pub error_code: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

impl AuthAuditEvent {
    pub fn new(
        tenant_id: Uuid,
        action: AuthAuditAction,
        outcome: AuditOutcome,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            event_id: Uuid::now_v7(),
            timestamp: now,
            action,
            outcome,
            tenant_id,
            actor_person_id: None,
            session_id: None,
            error_code: None,
            metadata: BTreeMap::new(),
        }
    }

    pub fn with_actor(mut self, person_id: Uuid) -> Self {
        self.actor_person_id = Some(person_id);
        self
    }

    pub fn with_session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    pub fn with_error_code(mut self, code: impl Into<String>) -> Self {
        self.error_code = Some(code.into());
        self
    }

    /// Attach a metadata key/value pair after mandatory secret/PII redaction.
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        let value = sanitize_metadata_value(&key, &value.into());
        self.metadata.insert(key, value);
        self
    }

    /// Project this audit record into a strictly allowlisted PII-free [`TechnicalTelemetryEvent`]
    /// safe for structured technical logs and OTLP spans/metrics.
    ///
    /// Drops `tenant_id`, `actor_person_id`, `session_id`, `client_ip`, `telegram_id`, and all free-text metadata!
    pub fn to_technical_projection(
        &self,
        route_template: &'static str,
        status_class: &'static str,
    ) -> TechnicalTelemetryEvent {
        TechnicalTelemetryEvent {
            action: self.action.as_str(),
            outcome: self.outcome.as_str(),
            route_template,
            status_class,
            error_code: self.error_code.clone(),
        }
    }
}

/// Strictly allowlisted technical telemetry projection safe for stdout/journald/OTLP.
///
/// Contains ZERO user IDs, ZERO tenant IDs, ZERO session IDs, ZERO IPs, ZERO Telegram IDs,
/// ZERO emails, ZERO raw paths, and ZERO arbitrary metadata!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechnicalTelemetryEvent {
    pub action: &'static str,
    pub outcome: &'static str,
    pub route_template: &'static str,
    pub status_class: &'static str,
    pub error_code: Option<String>,
}

/// Redact any sensitive metadata key or credential-shaped value before persistence.
pub fn sanitize_metadata_value(key: &str, value: &str) -> String {
    let lower_key = key.to_ascii_lowercase();
    if SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|frag| lower_key.contains(frag))
    {
        return REDACTED_MARKER.to_owned();
    }
    let trimmed = value.trim();
    if SENSITIVE_VALUE_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return REDACTED_MARKER.to_owned();
    }
    if looks_like_jwt(trimmed) {
        return REDACTED_MARKER.to_owned();
    }
    value.to_owned()
}

fn looks_like_jwt(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    a.starts_with("eyJ")
        && a.len() >= 10
        && b.len() >= 10
        && c.len() >= 10
        && [a, b, c].iter().all(|seg| {
            seg.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The log is written with `as_str` and read back with serde. A different spelling makes the
    /// whole log of the tenant unreadable.
    #[test]
    fn oauth_actions_are_read_back_the_way_they_are_written() {
        for action in [
            AuthAuditAction::OAuthStarted,
            AuthAuditAction::OAuthCallbackSucceeded,
            AuthAuditAction::OAuthCallbackFailed,
            AuthAuditAction::ErasureCancelled,
            AuthAuditAction::PersonalDataExported,
            AuthAuditAction::InvitationCreated,
            AuthAuditAction::InvitationRenewed,
            AuthAuditAction::InvitationRevoked,
            AuthAuditAction::InvitationAccepted,
            AuthAuditAction::InvitationRoleRefused,
            AuthAuditAction::MemberOnboarded,
            AuthAuditAction::MemberSuspended,
            AuthAuditAction::MemberResumed,
            AuthAuditAction::MemberEnded,
            AuthAuditAction::MemberSignedOut,
            AuthAuditAction::ContactReplacementStarted,
        ] {
            let read: AuthAuditAction =
                serde_json::from_value(serde_json::json!(action.as_str())).unwrap();
            assert_eq!(read, action);
        }
    }
}
