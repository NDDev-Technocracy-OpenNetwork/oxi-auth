//! Tenant checks, rate limits, and attempts to guess a secret.

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use oxi_auth_core::address_code::{invalid_tenant_bucket, ip_bucket_hash, network_failure_bucket};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::guessing::{self, Guess, GuessDecision, GuessMethod, GuessPermit, GuessSubject};
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::ports::{AttemptStore, DynAttemptStore, LetterStore, PlaceStore};
use oxi_auth_core::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::ClientDevice;
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::occasion::occasion_of;
use crate::sites::Site;
use crate::state::AuthRouterState;

pub(crate) async fn require_known_tenant(
    state: &AuthRouterState,
    tenant_id: Uuid,
    client_ip: &str,
) -> Result<(), HttpAuthError> {
    if state
        .places
        .organization_exists(tenant_id)
        .await
        .map_err(HttpAuthError::from)?
    {
        return Ok(());
    }
    let bucket = invalid_tenant_bucket(client_ip);
    if let Err(retry_after_secs) =
        take_request(state, CountKey::recent(&bucket), state.network_failures).await?
    {
        return Err(HttpAuthError::from(AuthError::RateLimited {
            retry_after_secs,
        }));
    }
    Err(HttpAuthError::from(AuthError::InvalidCredentials))
}

/// Count one request. The inner error is the number of seconds to wait.
async fn take_request(
    state: &AuthRouterState,
    key: CountKey<'_>,
    policy: RateLimitPolicy,
) -> Result<Result<(), u64>, HttpAuthError> {
    Ok(match state.attempts.take(key, policy.into()).await? {
        Taken::Allowed { .. } => Ok(()),
        Taken::Refused { retry_after_secs } => Err(retry_after_secs.unwrap_or(policy.window_secs)),
    })
}

pub(crate) async fn enforce_rate_limit(
    state: &AuthRouterState,
    bucket_key: &str,
    policy: RateLimitPolicy,
    tenant_id: Option<Uuid>,
    route_template: &'static str,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    enforce_keyed_rate_limit(
        state,
        CountKey::recent(bucket_key),
        policy,
        tenant_id,
        route_template,
        now,
    )
    .await
}

/// Like [`enforce_rate_limit`], but persisted in PostgreSQL across Valkey restarts (used for daily
/// anti-pumping spend caps on phone codes).
pub(crate) async fn enforce_lasting_rate_limit(
    state: &AuthRouterState,
    bucket_key: &str,
    policy: RateLimitPolicy,
    tenant_id: Option<Uuid>,
    route_template: &'static str,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    enforce_keyed_rate_limit(
        state,
        CountKey::lasting(bucket_key),
        policy,
        tenant_id,
        route_template,
        now,
    )
    .await
}

async fn enforce_keyed_rate_limit(
    state: &AuthRouterState,
    key: CountKey<'_>,
    policy: RateLimitPolicy,
    tenant_id: Option<Uuid>,
    route_template: &'static str,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    if let Err(retry_after_secs) = take_request(state, key, policy).await? {
        if let Some(tid) = tenant_id {
            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(tid, AuthAuditAction::RateLimited, AuditOutcome::Denied, now)
                    .with_error_code("rate_limited"),
                route_template,
                "4xx",
            )
            .await;
        }
        return Err(HttpAuthError::from(AuthError::RateLimited {
            retry_after_secs,
        }));
    }
    Ok(())
}

/// A route that is limited by what fails, not by how often it is used: a shared office with three hundred
/// readers is one address.
pub(crate) struct NetworkCheck<'a> {
    pub(crate) area: &'static str,
    pub(crate) client_ip: &'a str,
    pub(crate) tenant_id: Option<Uuid>,
    pub(crate) route_template: &'static str,
    pub(crate) now: DateTime<Utc>,
}

/// Do the work unless too much has failed for this network. Requests at the same moment may go over
/// the limit by at most their own number.
pub(crate) async fn judged_by_failures<T>(
    state: &AuthRouterState,
    check: NetworkCheck<'_>,
    work: impl Future<Output = Result<T, HttpAuthError>>,
) -> Result<T, HttpAuthError> {
    let name = network_failure_bucket(check.area, check.client_ip);
    let key = CountKey::recent(&name);
    let limit = Limit::from(state.network_failures);
    if let Taken::Refused { retry_after_secs } = state.attempts.peek(key, limit).await? {
        if let Some(tenant_id) = check.tenant_id {
            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(
                    tenant_id,
                    AuthAuditAction::RateLimited,
                    AuditOutcome::Denied,
                    check.now,
                )
                .with_error_code("rate_limited"),
                check.route_template,
                "4xx",
            )
            .await;
        }
        return Err(AuthError::RateLimited {
            retry_after_secs: retry_after_secs.unwrap_or(state.network_failures.window_secs),
        }
        .into());
    }
    let result = work.await;
    if let Err(err) = &result
        && (matches!(err.status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            || err.code == AuthError::AddressUnknown.code()
            || err.code == AuthError::ExistingAccount.code()
            || err.code == AuthError::NameUnknown.code())
    {
        // Refused means the network is over its limit already.
        state.attempts.take(key, limit).await?;
    }
    result
}

/// One attempt to guess a secret of a person, or of a login nobody has.
#[derive(Clone, Copy)]
pub(crate) struct GuessRequest<'a> {
    pub(crate) method: GuessMethod,
    pub(crate) tenant_id: Uuid,
    pub(crate) subject: GuessSubject<'a>,
    /// The person, if they take part in this organization. The audit log of an organization must
    /// not name anybody else, and must not even tell that a login belongs to somebody.
    pub(crate) member: Option<Uuid>,
    pub(crate) device: &'a ClientDevice,
    pub(crate) site: &'a Site,
    pub(crate) client_ip: &'a str,
    pub(crate) route_template: &'static str,
    pub(crate) now: DateTime<Utc>,
}

type Permit<'s> = GuessPermit<'s, DynAttemptStore<'static>>;

impl GuessRequest<'_> {
    fn person(&self) -> Option<Uuid> {
        match self.subject {
            GuessSubject::Person(person) => Some(person),
            GuessSubject::UnknownLogin(_) => None,
        }
    }

    async fn audit(
        &self,
        state: &AuthRouterState,
        action: AuthAuditAction,
        outcome: AuditOutcome,
        code: &'static str,
        status_class: &'static str,
    ) {
        let mut event =
            AuthAuditEvent::new(self.tenant_id, action, outcome, self.now).with_error_code(code);
        if let Some(member) = self.member {
            event = event.with_actor(member);
        }
        record_audit_and_telemetry(state, event, self.route_template, status_class).await;
    }

    /// Tell the person themselves. The audit log belongs to an organization they may take no part in.
    async fn warn(&self, state: &AuthRouterState, person: Uuid) -> AuthResult<()> {
        let occasion = match self.member {
            Some(_) => occasion_of(self.tenant_id, self.site, self.device, self.now)?,
            // The name and the site of a foreign organization would only confuse.
            None => Occasion::at(self.now).from_device(self.device.name().clone()),
        };
        state
            .letters
            .warn_person(person, SecurityEvent::UnknownDevicesClosed, &occasion)
            .await
    }

    /// Count the attempt before the secret is compared.
    pub(crate) async fn begin<'s>(
        &self,
        state: &'s AuthRouterState,
    ) -> Result<Permit<'s>, HttpAuthError> {
        let required = match self.method {
            GuessMethod::Password => DeviceLevel::FirstStep,
            GuessMethod::SecondFactor => DeviceLevel::SecondFactor,
        };
        let device = match self.person() {
            Some(person) => self.device.recognise(state, person, required, self.now)?,
            None => None,
        };
        let (limits, action, outcome, closed_err) = match self.method {
            GuessMethod::Password => (
                &state.password_limits,
                AuthAuditAction::RateLimited,
                AuditOutcome::Denied,
                AuthError::DeviceConfirmationRequired,
            ),
            GuessMethod::SecondFactor => (
                &state.second_factor_limits,
                AuthAuditAction::MfaLockedOut,
                AuditOutcome::SecurityAlert,
                AuthError::SecondFactorLocked,
            ),
        };
        let network = ip_bucket_hash(self.client_ip);
        let guess = Guess {
            method: self.method,
            subject: self.subject,
            device,
            network: &network,
        };
        let err = match guessing::begin(&*state.attempts, limits, guess).await? {
            GuessDecision::Allowed(permit) => return Ok(permit),
            GuessDecision::Wait { retry_after_secs } => AuthError::RateLimited { retry_after_secs },
            GuessDecision::Closed => closed_err,
        };
        self.audit(state, action, outcome, err.code(), "4xx").await;
        Err(err.into())
    }

    /// Count an attempt to verify a 128-bit recovery code: rate-limited alongside the second
    /// factor, but never blocked by TOTP's 100-failures-in-a-row lock.
    pub(crate) async fn begin_recovery_code<'s>(
        &self,
        state: &'s AuthRouterState,
        person: Uuid,
    ) -> Result<Permit<'s>, HttpAuthError> {
        let device = self
            .device
            .recognise(state, person, DeviceLevel::SecondFactor, self.now)?;
        let network = ip_bucket_hash(self.client_ip);
        let err = match guessing::begin_recovery_code(
            &*state.attempts,
            &state.second_factor_limits,
            person,
            device,
            &network,
        )
        .await?
        {
            GuessDecision::Allowed(permit) => return Ok(permit),
            GuessDecision::Wait { retry_after_secs } => AuthError::RateLimited { retry_after_secs },
            GuessDecision::Closed => AuthError::SecondFactorLocked,
        };
        self.audit(
            state,
            AuthAuditAction::MfaLockedOut,
            AuditOutcome::SecurityAlert,
            err.code(),
            "4xx",
        )
        .await;
        Err(err.into())
    }

    /// The secret was not accepted. Only a wrong secret is a guess: a replayed code or a store that
    /// did not answer is not held against the person.
    pub(crate) async fn fail(
        &self,
        state: &AuthRouterState,
        permit: Permit<'_>,
        err: AuthError,
    ) -> HttpAuthError {
        let ended = if is_wrong_secret(&err) {
            permit.failed().await.map(Some)
        } else {
            permit.release().await.map(|()| None)
        };
        let failure = match ended {
            Ok(failure) => failure,
            Err(store_err) => return store_err.into(),
        };
        let action = match self.method {
            GuessMethod::Password => AuthAuditAction::LoginFailed,
            GuessMethod::SecondFactor => AuthAuditAction::TotpFailed,
        };
        let http_err = HttpAuthError::from(err);
        let status_class = if http_err.status.is_server_error() {
            "5xx"
        } else {
            "4xx"
        };
        self.audit(
            state,
            action,
            AuditOutcome::Failure,
            http_err.code,
            status_class,
        )
        .await;
        if let Some(person) = self.person()
            && failure.is_some_and(|f| f.closed_unknown_devices)
        {
            match self.method {
                GuessMethod::Password => tracing::warn!(
                    name: "password_locked",
                    target: "oxi_auth.security",
                    route_template = self.route_template,
                    status_class,
                    error_category = "rate_limited",
                    "too many wrong passwords: unknown devices of a person are locked out"
                ),
                GuessMethod::SecondFactor => tracing::warn!(
                    name: "second_factor_locked",
                    target: "oxi_auth.security",
                    route_template = self.route_template,
                    status_class,
                    error_category = "rate_limited",
                    "too many wrong codes: unknown devices of a person are locked out"
                ),
            }
            if self.member.is_some() {
                self.audit(
                    state,
                    AuthAuditAction::UnknownDevicesClosed,
                    AuditOutcome::SecurityAlert,
                    self.method.as_str(),
                    status_class,
                )
                .await;
            }
            if let Err(err) = self.warn(state, person).await {
                return err.into();
            }
        }
        http_err
    }
}

const fn is_wrong_secret(err: &AuthError) -> bool {
    matches!(
        err,
        AuthError::InvalidCredentials | AuthError::InvalidTotpCode | AuthError::InvalidRecoveryCode
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_wrong_secret_is_a_guess() {
        assert!(is_wrong_secret(&AuthError::InvalidCredentials));
        assert!(is_wrong_secret(&AuthError::InvalidTotpCode));
        assert!(is_wrong_secret(&AuthError::InvalidRecoveryCode));
        assert!(!is_wrong_secret(&AuthError::TotpReplayDetected));
        assert!(!is_wrong_secret(&AuthError::StoreUnavailable(
            "transient pg error".to_owned()
        )));
        assert!(!is_wrong_secret(&AuthError::Serialization(
            "corrupt payload".to_owned()
        )));
        assert!(!is_wrong_secret(&AuthError::SealingError(
            "key ring error".to_owned()
        )));
    }
}
