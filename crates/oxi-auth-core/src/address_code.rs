//! Domain rules, rate-limit buckets, and pending mail for transactional `address_validation` codes.
//!
//! Shared by HTTP `POST /v1/auth/email-otp/{start,verify}` (`oxi-auth-axum`) and server-side
//! transactional calls inside `AuthTx<'_, Identity>` (`oxi-auth-pg`) so both paths enforce the
//! exact same HMAC derivation, TTL, attempt limits, and `tells_unknown_address` rules.

use std::fmt;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::contact::Email;
use crate::error::{AuthError, AuthResult};
use crate::factors::{generate_email_otp, hash_email_otp};
use crate::mail::{Language, Mail, MailData, MailKind, MailPlace, MailRecipient, MailSender};
use crate::one_time::{CodePurpose, OneTimeCode, OneTimeValue, hash_id};
use crate::people::PeopleRules;
use crate::ports::{AttemptStore, OneTimeStore};
use crate::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use crate::secret::{SecretString, ct_eq_str, domain_hash_hex, random_base64url};
use crate::sign_in::SignInRules;

/// Lifetime of an issued email one-time code (10 minutes).
pub const EMAIL_CODE_TTL: TimeDelta = TimeDelta::minutes(10);

/// Domain separation label for normalized email address hashes in `one_time_codes` and rate limits.
pub const EMAIL_HASH_CONTEXT: &str = "oxi-auth.email-hash.v1";

/// Domain separation label for client IP rate-limit buckets.
pub const RL_BUCKET_CONTEXT: &str = "oxi-auth.rl-bucket.v1";

/// `one_time_values.kind` used to deduplicate transactional `address_validation` starts by key.
pub const ADDRESS_CODE_START_KIND: &str = "address_code_start";

/// Shared `network_failures` area for open address lookup refusals (`AddressUnknown` / `ExistingAccount`).
pub const UNKNOWN_ADDRESS_FAILURE_AREA: &str = "unknown_address";

/// Shared `network_failures` area for failed email code verification attempts.
pub const EMAIL_CODE_FAILURE_AREA: &str = "email_code";

/// Maximum accepted byte length for a caller-supplied idempotency key.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;

/// Domain-separated hash of a normalized email address.
#[must_use]
pub fn email_target_hash(email: &Email) -> String {
    domain_hash_hex(EMAIL_HASH_CONTEXT, email.key().as_bytes())
}

/// Domain-separated hash of a client IP string for rate-limit keys.
#[must_use]
pub fn ip_bucket_hash(client_ip: &str) -> String {
    domain_hash_hex(RL_BUCKET_CONTEXT, client_ip.as_bytes())
}

/// Generate a fresh opaque email OTP challenge identifier (`eotp_...`).
#[must_use]
pub fn new_email_challenge_id() -> String {
    format!("eotp_{}", random_base64url(24))
}

/// Per-network request-rate bucket shared with `POST /v1/auth/email-otp/start`.
#[must_use]
pub fn network_request_bucket(client_ip: &str) -> String {
    format!("email_otp_ip:{}", ip_bucket_hash(client_ip))
}

/// Per-network failure bucket for unknown organization probes.
#[must_use]
pub fn invalid_tenant_bucket(client_ip: &str) -> String {
    format!("invalid_tenant:{}", ip_bucket_hash(client_ip))
}

/// Per-network failure bucket for a named `network_failures` area.
#[must_use]
pub fn network_failure_bucket(area: &str, client_ip: &str) -> String {
    format!("network_failures:{area}:{}", ip_bucket_hash(client_ip))
}

/// Unknown-device email-sending limits applied to unauthenticated `address_validation` codes.
#[must_use]
pub fn stranger_email_code_limits(
    email_hash: &str,
    client_ip: &str,
) -> [(String, RateLimitPolicy); 3] {
    let network = ip_bucket_hash(client_ip);
    stranger_email_code_limits_from_hashes(email_hash, &network)
}

/// Same as [`stranger_email_code_limits`] when `ip_hash` has already been computed by
/// [`ip_bucket_hash`], avoiding retention of raw client IP strings.
#[must_use]
pub fn stranger_email_code_limits_from_hashes(
    email_hash: &str,
    ip_hash: &str,
) -> [(String, RateLimitPolicy); 3] {
    [
        (
            format!("email_code_network:{email_hash}:{ip_hash}"),
            RateLimitPolicy::email_code_network(),
        ),
        (
            format!("email_code_network_day:{email_hash}:{ip_hash}"),
            RateLimitPolicy::email_code_network_day(),
        ),
        (
            format!("email_code_day:{email_hash}"),
            RateLimitPolicy::email_code_day(),
        ),
    ]
}

/// Stored idempotency record for transactional `address_validation` starts (`one_time_values`
/// with kind [`ADDRESS_CODE_START_KIND`]). Contains no raw email PII or plaintext OTP code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressCodeStartRecord {
    pub challenge_id: String,
    pub target_hash: String,
    pub expires_at: DateTime<Utc>,
    /// `true` once the email for `challenge_id` has been accepted by [`MailSender::send`].
    /// While `false`, a retry with the same idempotency key issues a fresh code instead of
    /// silently suppressing delivery.
    #[serde(default)]
    pub delivered: bool,
}

impl fmt::Debug for AddressCodeStartRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressCodeStartRecord")
            .field("challenge_id", &"[REDACTED]")
            .field("target_hash", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("delivered", &self.delivered)
            .finish()
    }
}

/// Validate and hash an idempotency key scoped to `tenant_id`.
pub fn idempotency_hash(tenant_id: Uuid, key: &str) -> AuthResult<String> {
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_BYTES || key.chars().any(char::is_control)
    {
        return Err(AuthError::InvalidConfig(format!(
            "idempotency_key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} non-control bytes"
        )));
    }
    let mut scoped = format!("{tenant_id}:{key}");
    let digest = hash_id(ADDRESS_CODE_START_KIND, &scoped);
    scoped.zeroize();
    Ok(digest)
}

/// Construct the standard email payload for any one-time email code.
#[must_use]
pub fn build_code_mail(
    place: MailPlace,
    language: Option<Language>,
    kind: MailKind,
    email: &Email,
    code: SecretString,
) -> Mail {
    Mail {
        id: Uuid::now_v7(),
        place,
        language,
        kind,
        recipient: MailRecipient::from_verified(email.key()),
        data: MailData::new()
            .text("code", code)
            .number("minutes", EMAIL_CODE_TTL.num_minutes()),
    }
}

/// Policy and signing key material for starting and verifying `address_validation` email codes.
///
/// Matches `POST /v1/auth/email-otp/{start,verify}`. Hosts embedding `oxi-auth-axum` should
/// construct this via `AuthRouterState::address_code_policy()` so HTTP and transactional server
/// calls share the exact same HMAC secret, rules, and rate limits.
#[derive(Clone)]
pub struct AddressCodePolicy {
    mac_secret: SecretString,
    pub sign_in_rules: SignInRules,
    pub people_rules: PeopleRules,
    pub network_requests: RateLimitPolicy,
    pub network_failures: RateLimitPolicy,
}

impl AddressCodePolicy {
    /// Construct a policy with the given OTP MAC secret (`pseudonym_salt`) and default rules/limits.
    #[must_use]
    pub fn new(mac_secret: SecretString) -> Self {
        Self {
            mac_secret,
            sign_in_rules: SignInRules::default(),
            people_rules: PeopleRules::default(),
            network_requests: RateLimitPolicy::network_requests_default(),
            network_failures: RateLimitPolicy::network_failures_default(),
        }
    }

    #[must_use]
    pub fn with_sign_in_rules(mut self, rules: SignInRules) -> Self {
        self.sign_in_rules = rules;
        self
    }

    #[must_use]
    pub const fn with_people_rules(mut self, rules: PeopleRules) -> Self {
        self.people_rules = rules;
        self
    }

    #[must_use]
    pub const fn with_network_requests(mut self, policy: RateLimitPolicy) -> Self {
        self.network_requests = policy;
        self
    }

    #[must_use]
    pub const fn with_network_failures(mut self, policy: RateLimitPolicy) -> Self {
        self.network_failures = policy;
        self
    }

    /// Generate a fresh 8-digit `address_validation` OTP code and its keyed HMAC digest.
    #[must_use]
    pub fn generate_otp(&self, tenant_id: Uuid, target_hash: &str) -> (SecretString, String) {
        generate_email_otp(
            tenant_id,
            target_hash,
            CodePurpose::AddressValidation,
            self.mac_secret.expose_secret().as_bytes(),
        )
    }

    /// Constant-time check of `candidate` against the stored `code`'s keyed HMAC digest.
    #[must_use]
    pub fn matches_otp(&self, code: &OneTimeCode, candidate: &str) -> bool {
        let expected = hash_email_otp(
            code.tenant_id,
            &code.target_hash,
            code.purpose,
            candidate,
            self.mac_secret.expose_secret().as_bytes(),
        );
        ct_eq_str(&expected, &code.code_hash)
    }
}

impl fmt::Debug for AddressCodePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressCodePolicy")
            .field("mac_secret", &"[REDACTED]")
            .field("sign_in_rules", &self.sign_in_rules)
            .field("people_rules", &self.people_rules)
            .field("network_requests", &self.network_requests)
            .field("network_failures", &self.network_failures)
            .finish()
    }
}

/// Parameters for starting an `address_validation` code inside `AuthTx<'_, Identity>`.
#[derive(Clone)]
pub struct StartAddressCodeRequest<'a> {
    pub tenant_id: Uuid,
    /// Place whose branding and templates apply. `None` defaults to `tenant_id` (organization root).
    pub place_id: Option<Uuid>,
    pub email: &'a Email,
    pub language: Option<Language>,
    pub client_ip: &'a str,
    /// Optional idempotency key (for example, a project draft ID or HTTP `Idempotency-Key`).
    ///
    /// After successful delivery a retry returns the same `challenge_id` with `mail: None`.
    /// Until then a new start can replace the undelivered attempt with a fresh code.
    pub idempotency_key: Option<&'a str>,
    pub now: DateTime<Utc>,
}

impl fmt::Debug for StartAddressCodeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartAddressCodeRequest")
            .field("tenant_id", &self.tenant_id)
            .field("place_id", &self.place_id)
            .field("email", &"[REDACTED]")
            .field("language", &self.language)
            .field("client_ip", &"[REDACTED]")
            .field(
                "idempotency_key",
                &self.idempotency_key.map(|_| "[REDACTED]"),
            )
            .field("now", &self.now)
            .finish()
    }
}

#[derive(Clone)]
struct AddressCodeDeliveryMark {
    tenant_id: Uuid,
    idempotency_hash: String,
    challenge_id: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeliveryState {
    Pending,
    Sending,
    Delivered,
}

impl AddressCodeDeliveryMark {
    fn payload(&self, email_hash: &str, state: DeliveryState) -> AuthResult<serde_json::Value> {
        let record = AddressCodeStartRecord {
            challenge_id: self.challenge_id.clone(),
            target_hash: email_hash.to_owned(),
            expires_at: self.expires_at,
            delivered: state == DeliveryState::Delivered,
        };
        let mut payload =
            serde_json::to_value(record).map_err(|e| AuthError::Serialization(e.to_string()))?;
        // Keep pending and delivered rows compatible with earlier releases. A new start can
        // still replace an in-flight challenge if the worker disappears.
        if state == DeliveryState::Sending {
            payload["sending"] = true.into();
        }
        Ok(payload)
    }
}

/// Email prepared inside a project transaction to be delivered strictly AFTER `tx.commit().await`.
///
/// If the transaction rolls back, drop this value without calling [`Self::send`] so no email ever
/// leaves the server and no per-email send-rate bucket is burned for an uncommitted draft or code.
#[must_use = "send this email only after the transaction commits, or drop it on rollback"]
#[derive(Clone)]
pub struct PendingAddressCodeMail {
    mail: Mail,
    email_hash: String,
    ip_hash: String,
    delivery_mark: Option<AddressCodeDeliveryMark>,
}

impl PendingAddressCodeMail {
    /// Construct a pending `address_code` email from verified parts.
    pub fn from_parts(
        place: MailPlace,
        language: Option<Language>,
        email: &Email,
        code: SecretString,
        client_ip: &str,
    ) -> Self {
        Self {
            mail: build_code_mail(place, language, MailKind::ADDRESS_CODE, email, code),
            email_hash: email_target_hash(email),
            ip_hash: ip_bucket_hash(client_ip),
            delivery_mark: None,
        }
    }

    /// Attach idempotency metadata so [`Self::send`] skips already-delivered or superseded attempts
    /// and marks the stored [`AddressCodeStartRecord`] as `delivered = true` once [`MailSender`]
    /// succeeds.
    pub fn with_idempotency_delivery(
        mut self,
        tenant_id: Uuid,
        idempotency_hash: String,
        challenge_id: String,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        self.delivery_mark = Some(AddressCodeDeliveryMark {
            tenant_id,
            idempotency_hash,
            challenge_id,
            issued_at,
            expires_at,
        });
        self
    }

    /// Stable message identifier preserved across delivery retries.
    #[must_use]
    pub const fn mail_id(&self) -> Uuid {
        self.mail.id
    }

    /// Place path determining sender branding and templates.
    #[must_use]
    pub const fn place(&self) -> &MailPlace {
        &self.mail.place
    }

    /// Optional preferred language tag for rendering templates.
    #[must_use]
    pub const fn language(&self) -> Option<&Language> {
        self.mail.language.as_ref()
    }

    /// After commit, pass the pending value to a worker or call this method directly.
    /// Only the supplied [`MailSender`] receives the mail, after all three limits are taken
    /// and the pending challenge has been claimed by compare-and-set.
    ///
    /// Returns `Ok(false)` without contacting the sender for a superseded, in-flight or
    /// delivered challenge. A sender error releases the limits and allows another attempt.
    /// Once accepted, the mail stays charged even if a newer start wins the final write.
    /// A store error at that point cannot undo the send.
    pub async fn send<S, A, O>(&self, sender: &S, attempts: &A, one_time: &O) -> AuthResult<bool>
    where
        S: MailSender + ?Sized,
        A: AttemptStore + ?Sized,
        O: OneTimeStore + ?Sized,
    {
        if !self.check_pending_delivery_record(one_time).await? {
            return Ok(false);
        }

        let taken = self.take_send_limits(attempts).await?;
        let claimed = self
            .transition(one_time, DeliveryState::Pending, DeliveryState::Sending)
            .await;
        if !matches!(claimed, Ok(true)) {
            give_back_send_limits(attempts, &taken).await;
            return claimed;
        }

        if let Err(err) = sender.send(&self.mail).await {
            give_back_send_limits(attempts, &taken).await;
            self.transition(one_time, DeliveryState::Sending, DeliveryState::Pending)
                .await?;
            return Err(AuthError::from(err));
        }

        self.transition(one_time, DeliveryState::Sending, DeliveryState::Delivered)
            .await?;
        Ok(true)
    }

    async fn check_pending_delivery_record<O: OneTimeStore + ?Sized>(
        &self,
        one_time: &O,
    ) -> AuthResult<bool> {
        let Some(mark) = &self.delivery_mark else {
            return Ok(true);
        };
        let payload = one_time
            .read_value(
                ADDRESS_CODE_START_KIND,
                &mark.idempotency_hash,
                mark.issued_at,
            )
            .await?;
        let Some(payload) = payload else {
            return Err(AuthError::Conflict(
                "address code start record is missing or expired; commit before sending mail"
                    .to_owned(),
            ));
        };
        Ok(payload == mark.payload(&self.email_hash, DeliveryState::Pending)?)
    }

    async fn take_send_limits<A: AttemptStore + ?Sized>(
        &self,
        attempts: &A,
    ) -> AuthResult<Vec<String>> {
        let send_limits = stranger_email_code_limits_from_hashes(&self.email_hash, &self.ip_hash);
        let mut taken_buckets = Vec::with_capacity(send_limits.len());
        for (bucket, limit_policy) in send_limits {
            match attempts
                .take(CountKey::recent(&bucket), Limit::from(limit_policy))
                .await
            {
                Ok(Taken::Allowed { .. }) => taken_buckets.push(bucket),
                Err(err) => {
                    give_back_send_limits(attempts, &taken_buckets).await;
                    return Err(err);
                }
                Ok(Taken::Refused { retry_after_secs }) => {
                    give_back_send_limits(attempts, &taken_buckets).await;
                    return Err(AuthError::RateLimited {
                        retry_after_secs: retry_after_secs.unwrap_or(limit_policy.window_secs),
                    });
                }
            }
        }
        Ok(taken_buckets)
    }

    async fn transition<O: OneTimeStore + ?Sized>(
        &self,
        one_time: &O,
        from: DeliveryState,
        to: DeliveryState,
    ) -> AuthResult<bool> {
        let Some(mark) = &self.delivery_mark else {
            return Ok(true);
        };
        let expected_payload = mark.payload(&self.email_hash, from)?;
        let value = OneTimeValue {
            kind: ADDRESS_CODE_START_KIND,
            id_hash: mark.idempotency_hash.clone(),
            tenant_id: mark.tenant_id,
            person_id: None,
            payload: mark.payload(&self.email_hash, to)?,
            expires_at: mark.expires_at,
        };
        one_time
            .compare_and_swap_value(&expected_payload, value, mark.issued_at)
            .await
    }
}

async fn give_back_send_limits<A: AttemptStore + ?Sized>(attempts: &A, buckets: &[String]) {
    for bucket in buckets {
        let _ = attempts.give_back(CountKey::recent(bucket)).await;
    }
}

impl fmt::Debug for PendingAddressCodeMail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAddressCodeMail")
            .field("id", &self.mail.id)
            .field("kind", &self.mail.kind)
            .field("place", &self.mail.place)
            .field("language", &self.mail.language)
            .field("recipient", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("has_idempotency_mark", &self.delivery_mark.is_some())
            .finish()
    }
}

/// Result of starting an `address_validation` code inside `AuthTx<'_, Identity>`.
#[must_use = "commit the transaction and then send `mail` if present"]
#[derive(Clone)]
pub struct StartedAddressCode {
    /// Opaque challenge identifier passed back to verify the code.
    pub challenge_id: String,
    /// Absolute timestamp after which the code is no longer valid.
    pub expires_at: DateTime<Utc>,
    /// Remaining lifetime in seconds (600 on fresh issuance, matching `EmailOtpStartResponse`).
    pub expires_in_secs: u64,
    /// `Some(mail)` when a fresh code was created in this transaction; `None` when an idempotent
    /// replay matched an already-delivered request so no second email should be sent.
    pub mail: Option<PendingAddressCodeMail>,
}

impl StartedAddressCode {
    /// `true` when this call replayed an already-delivered idempotency key and produced no new mail.
    #[must_use]
    pub const fn is_replay(&self) -> bool {
        self.mail.is_none()
    }

    /// Borrow the pending mail, if this transaction created a fresh code.
    #[must_use]
    pub const fn pending_mail(&self) -> Option<&PendingAddressCodeMail> {
        self.mail.as_ref()
    }

    /// Take ownership of the pending mail, if present.
    pub fn take_mail(&mut self) -> Option<PendingAddressCodeMail> {
        self.mail.take()
    }

    /// Enforce per-email send limits, deliver the pending email after `tx.commit().await`, and
    /// mark any idempotency record as delivered.
    ///
    /// Returns `Ok(true)` if an email was sent, or `Ok(false)` on an idempotent replay where the
    /// email was already delivered or superseded.
    pub async fn send_mail<S, A, O>(
        &self,
        sender: &S,
        attempts: &A,
        one_time: &O,
    ) -> AuthResult<bool>
    where
        S: MailSender + ?Sized,
        A: AttemptStore + ?Sized,
        O: OneTimeStore + ?Sized,
    {
        match &self.mail {
            Some(pending) => pending.send(sender, attempts, one_time).await,
            None => Ok(false),
        }
    }
}

impl fmt::Debug for StartedAddressCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartedAddressCode")
            .field("challenge_id", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("has_mail", &self.mail.is_some())
            .finish()
    }
}

/// Parameters for verifying an `address_validation` code inside `AuthTx<'_, Identity>`.
#[derive(Clone)]
pub struct VerifyAddressCodeRequest<'a> {
    pub tenant_id: Uuid,
    pub challenge_id: &'a str,
    pub code: &'a str,
    pub email: &'a Email,
    pub client_ip: &'a str,
    pub now: DateTime<Utc>,
}

impl fmt::Debug for VerifyAddressCodeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyAddressCodeRequest")
            .field("tenant_id", &self.tenant_id)
            .field("challenge_id", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("email", &"[REDACTED]")
            .field("client_ip", &"[REDACTED]")
            .field("now", &self.now)
            .finish()
    }
}

/// Outcome of verifying an `address_validation` email code inside `AuthTx<'_, Identity>`.
#[derive(Clone, PartialEq, Eq)]
pub enum VerifiedAddressCode {
    /// The email is not yet confirmed by any existing account.
    ///
    /// A single-use `AddressProof` has been persisted in `one_time_values` inside the same
    /// transaction (matching `POST /v1/auth/email-otp/verify`). Pass `address_proof` to a later
    /// registration step or redeem it immediately with `redeem_address_proof` in the same tx.
    NewAddress {
        /// Opaque single-use proof token (`addr_...`), matching `EmailOtpVerifyResponse::address_proof`.
        address_proof: String,
        /// When the `AddressProof` expires.
        proof_expires_at: DateTime<Utc>,
    },
    /// The email is already a verified contact of an existing account.
    ///
    /// Matches `POST /v1/auth/email-otp/verify` returning `existing_account: true, address_proof: None`.
    ExistingAccount,
}

impl VerifiedAddressCode {
    /// Borrow the single-use `address_proof` token when this is a brand-new address.
    #[must_use]
    pub fn address_proof(&self) -> Option<&str> {
        match self {
            Self::NewAddress { address_proof, .. } => Some(address_proof.as_str()),
            Self::ExistingAccount => None,
        }
    }

    /// `true` when the verified email already belongs to an existing account.
    #[must_use]
    pub const fn is_existing_account(&self) -> bool {
        matches!(self, Self::ExistingAccount)
    }
}

impl fmt::Debug for VerifiedAddressCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewAddress {
                proof_expires_at, ..
            } => f
                .debug_struct("VerifiedAddressCode::NewAddress")
                .field("address_proof", &"[REDACTED]")
                .field("proof_expires_at", proof_expires_at)
                .finish(),
            Self::ExistingAccount => f.write_str("VerifiedAddressCode::ExistingAccount"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::audit::AuditEntry;
    use crate::mail::MailError;
    use crate::one_time::{CODE_ATTEMPTS, CodeChannel, ReplayGuard, hash_code_id};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("unit test future unexpectedly returned Pending"),
        }
    }

    #[derive(Default)]
    struct TestAttemptCounter {
        counts: Mutex<HashMap<String, u32>>,
    }

    impl TestAttemptCounter {
        fn count(&self, bucket: &str) -> u32 {
            *self.counts.lock().unwrap().get(bucket).unwrap_or(&0)
        }
    }

    impl AttemptStore for TestAttemptCounter {
        async fn take(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
            let mut counts = self.counts.lock().unwrap();
            let entry = counts.entry(key.name.to_owned()).or_insert(0);
            if *entry >= limit.max {
                return Ok(Taken::Refused {
                    retry_after_secs: limit.window_secs,
                });
            }
            *entry += 1;
            Ok(Taken::Allowed { used: *entry })
        }

        async fn peek(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
            let counts = self.counts.lock().unwrap();
            let used = *counts.get(key.name).unwrap_or(&0);
            if used >= limit.max {
                Ok(Taken::Refused {
                    retry_after_secs: limit.window_secs,
                })
            } else {
                Ok(Taken::Allowed { used })
            }
        }

        async fn give_back(&self, key: CountKey<'_>) -> AuthResult<()> {
            let mut counts = self.counts.lock().unwrap();
            if let Some(entry) = counts.get_mut(key.name)
                && *entry > 0
            {
                *entry -= 1;
            }
            Ok(())
        }

        async fn clear(&self, key: CountKey<'_>) -> AuthResult<()> {
            self.counts.lock().unwrap().remove(key.name);
            Ok(())
        }
    }

    type RecordMap = HashMap<(String, String), OneTimeValue>;
    type RecordHook = Box<dyn FnMut(&mut RecordMap) + Send>;

    #[derive(Default)]
    struct TestOneTimeRecords {
        rows: Mutex<RecordMap>,
        on_read: Mutex<Option<RecordHook>>,
    }

    impl TestOneTimeRecords {
        fn insert_start_record(
            &self,
            tenant_id: Uuid,
            id_hash: &str,
            record: &AddressCodeStartRecord,
        ) {
            let value = OneTimeValue {
                kind: ADDRESS_CODE_START_KIND,
                id_hash: id_hash.to_owned(),
                tenant_id,
                person_id: None,
                payload: serde_json::to_value(record).unwrap(),
                expires_at: record.expires_at,
            };
            self.rows.lock().unwrap().insert(
                (ADDRESS_CODE_START_KIND.to_owned(), id_hash.to_owned()),
                value,
            );
        }

        fn start_record(&self, id_hash: &str) -> Option<AddressCodeStartRecord> {
            self.rows
                .lock()
                .unwrap()
                .get(&(ADDRESS_CODE_START_KIND.to_owned(), id_hash.to_owned()))
                .map(|row| serde_json::from_value(row.payload.clone()).unwrap())
        }

        fn set_on_read_once(&self, hook: impl FnMut(&mut RecordMap) + Send + 'static) {
            *self.on_read.lock().unwrap() = Some(Box::new(hook));
        }
    }

    impl OneTimeStore for TestOneTimeRecords {
        async fn put_value(&self, value: OneTimeValue, _now: DateTime<Utc>) -> AuthResult<()> {
            self.rows
                .lock()
                .unwrap()
                .insert((value.kind.to_owned(), value.id_hash.clone()), value);
            Ok(())
        }

        async fn upsert_value(&self, value: OneTimeValue, _now: DateTime<Utc>) -> AuthResult<()> {
            self.rows
                .lock()
                .unwrap()
                .insert((value.kind.to_owned(), value.id_hash.clone()), value);
            Ok(())
        }

        async fn compare_and_swap_value(
            &self,
            expected_payload: &serde_json::Value,
            replacement: OneTimeValue,
            now: DateTime<Utc>,
        ) -> AuthResult<bool> {
            let mut rows = self.rows.lock().unwrap();
            let key = (replacement.kind.to_owned(), replacement.id_hash.clone());
            let Some(current) = rows.get_mut(&key) else {
                return Ok(false);
            };
            if current.tenant_id != replacement.tenant_id
                || current.expires_at <= now
                || current.payload != *expected_payload
            {
                return Ok(false);
            }
            current.payload = replacement.payload;
            current.expires_at = replacement.expires_at;
            Ok(true)
        }

        async fn read_value(
            &self,
            kind: &str,
            id_hash: &str,
            now: DateTime<Utc>,
        ) -> AuthResult<Option<serde_json::Value>> {
            let result = {
                let rows = self.rows.lock().unwrap();
                rows.get(&(kind.to_owned(), id_hash.to_owned()))
                    .filter(|row| row.expires_at > now)
                    .map(|row| row.payload.clone())
            };
            if let Some(mut hook) = self.on_read.lock().unwrap().take() {
                let mut rows = self.rows.lock().unwrap();
                hook(&mut rows);
            }
            Ok(result)
        }

        async fn take_value(
            &self,
            kind: &str,
            id_hash: &str,
            now: DateTime<Utc>,
        ) -> AuthResult<Option<serde_json::Value>> {
            let mut rows = self.rows.lock().unwrap();
            let key = (kind.to_owned(), id_hash.to_owned());
            if rows.get(&key).is_some_and(|row| row.expires_at > now) {
                Ok(rows.remove(&key).map(|row| row.payload))
            } else {
                Ok(None)
            }
        }

        async fn delete_value(&self, kind: &str, id_hash: &str) -> AuthResult<()> {
            self.rows
                .lock()
                .unwrap()
                .remove(&(kind.to_owned(), id_hash.to_owned()));
            Ok(())
        }

        async fn put_code(&self, _code: OneTimeCode, _now: DateTime<Utc>) -> AuthResult<()> {
            Ok(())
        }

        async fn put_code_with_audit(
            &self,
            _code: OneTimeCode,
            _audit: AuditEntry,
            _now: DateTime<Utc>,
        ) -> AuthResult<()> {
            Ok(())
        }

        async fn try_code(
            &self,
            _id_hash: &str,
            _channel: CodeChannel,
            _purpose: CodePurpose,
            _now: DateTime<Utc>,
        ) -> AuthResult<Option<OneTimeCode>> {
            Ok(None)
        }

        async fn spend_code(&self, _id_hash: &str) -> AuthResult<bool> {
            Ok(false)
        }

        async fn use_once(
            &self,
            _guard: ReplayGuard,
            _digest: &str,
            _ttl_secs: u32,
        ) -> AuthResult<bool> {
            Ok(true)
        }
    }

    struct TestMailer {
        sent: Mutex<usize>,
        on_send: Mutex<Option<Box<dyn FnMut() + Send>>>,
    }

    impl TestMailer {
        fn new() -> Self {
            Self {
                sent: Mutex::new(0),
                on_send: Mutex::new(None),
            }
        }

        fn with_on_send_once(hook: impl FnMut() + Send + 'static) -> Self {
            Self {
                sent: Mutex::new(0),
                on_send: Mutex::new(Some(Box::new(hook))),
            }
        }

        fn sent(&self) -> usize {
            *self.sent.lock().unwrap()
        }
    }

    impl MailSender for TestMailer {
        async fn send(&self, mail: &Mail) -> Result<(), MailError> {
            assert_eq!(mail.kind, MailKind::ADDRESS_CODE);
            if let Some(mut hook) = self.on_send.lock().unwrap().take() {
                hook();
            }
            *self.sent.lock().unwrap() += 1;
            Ok(())
        }
    }

    fn pending_with_idem(
        tenant_id: Uuid,
        email: &Email,
        client_ip: &str,
        idem_key: &str,
        challenge_id: &str,
        now: DateTime<Utc>,
        one_time: &TestOneTimeRecords,
    ) -> (PendingAddressCodeMail, String) {
        let expires_at = now + EMAIL_CODE_TTL;
        let idem_hash = idempotency_hash(tenant_id, idem_key).unwrap();
        let record = AddressCodeStartRecord {
            challenge_id: challenge_id.to_owned(),
            target_hash: email_target_hash(email),
            expires_at,
            delivered: false,
        };
        one_time.insert_start_record(tenant_id, &idem_hash, &record);
        let pending = PendingAddressCodeMail::from_parts(
            MailPlace::root(tenant_id),
            None,
            email,
            SecretString::new("12345678".to_owned()),
            client_ip,
        )
        .with_idempotency_delivery(
            tenant_id,
            idem_hash.clone(),
            challenge_id.to_owned(),
            now,
            expires_at,
        );
        (pending, idem_hash)
    }

    #[test]
    fn idempotency_hash_validates_and_scopes_by_tenant() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        assert!(idempotency_hash(a, "").is_err());
        assert!(idempotency_hash(a, "line\nbreak").is_err());
        assert!(idempotency_hash(a, &"x".repeat(MAX_IDEMPOTENCY_KEY_BYTES + 1)).is_err());

        let ok_a = idempotency_hash(a, "draft-42").unwrap();
        let ok_b = idempotency_hash(b, "draft-42").unwrap();
        assert_ne!(ok_a, ok_b);
        assert_eq!(ok_a, idempotency_hash(a, "draft-42").unwrap());
    }

    #[test]
    fn policy_generates_and_verifies_address_validation_otp() {
        let tenant = Uuid::now_v7();
        let email = Email::parse("reader@delivery.test").unwrap();
        let target_hash = email_target_hash(&email);
        let policy = AddressCodePolicy::new(SecretString::new("0123456789abcdef".to_owned()));
        let (code, code_hash) = policy.generate_otp(tenant, &target_hash);
        let stored = OneTimeCode {
            id_hash: hash_code_id("eotp_test"),
            tenant_id: tenant,
            person_id: None,
            channel: CodeChannel::Email,
            purpose: CodePurpose::AddressValidation,
            claim: None,
            target_hash,
            code_hash,
            attempts_left: CODE_ATTEMPTS,
            expires_at: Utc::now() + EMAIL_CODE_TTL,
        };
        assert!(policy.matches_otp(&stored, code.expose_secret()));
        assert!(!policy.matches_otp(&stored, "00000000"));
        let other = AddressCodePolicy::new(SecretString::new("fedcba9876543210".to_owned()));
        assert!(!other.matches_otp(&stored, code.expose_secret()));
    }

    #[test]
    fn worker_and_direct_send_charge_once_before_delivery() {
        let tenant = Uuid::now_v7();
        let now = Utc::now();

        // 1. A worker with an idempotency key charges all 3
        //    buckets once per delivery, ignores duplicates, and hits RateLimited on the 4th.
        let worker = TestMailer::new();
        let email_oob = Email::parse("oob-unit@delivery.test").unwrap();
        let ip_oob = "198.51.100.1";
        let attempts_oob = TestAttemptCounter::default();
        let one_time_oob = TestOneTimeRecords::default();
        let limits_oob = stranger_email_code_limits(&email_target_hash(&email_oob), ip_oob);

        for i in 0..3 {
            let (pending, hash) = pending_with_idem(
                tenant,
                &email_oob,
                ip_oob,
                &format!("oob-{i}"),
                &format!("eotp_oob_{i}"),
                now,
                &one_time_oob,
            );
            assert!(block_on(pending.send(&worker, &attempts_oob, &one_time_oob)).unwrap());
            assert!(one_time_oob.start_record(&hash).unwrap().delivered);
            // Duplicate call returns Ok(false) and must not charge again.
            assert!(!block_on(pending.send(&worker, &attempts_oob, &one_time_oob)).unwrap());
        }
        for (bucket, _) in &limits_oob {
            assert_eq!(attempts_oob.count(bucket), 3, "bucket {bucket}");
        }
        let (fourth, fourth_hash) = pending_with_idem(
            tenant,
            &email_oob,
            ip_oob,
            "oob-3",
            "eotp_oob_3",
            now,
            &one_time_oob,
        );
        let limited = block_on(fourth.send(&worker, &attempts_oob, &one_time_oob));
        assert!(matches!(limited, Err(AuthError::RateLimited { .. })));
        assert!(!one_time_oob.start_record(&fourth_hash).unwrap().delivered);
        assert_eq!(worker.sent(), 3);

        // 2. A worker without an idempotency key also charges all 3 buckets.
        let worker = TestMailer::new();
        let email_no_idem = Email::parse("oob-noidem@delivery.test").unwrap();
        let ip_no_idem = "198.51.100.2";
        let attempts_no_idem = TestAttemptCounter::default();
        let one_time_no_idem = TestOneTimeRecords::default();
        for _ in 0..3 {
            let pending = PendingAddressCodeMail::from_parts(
                MailPlace::root(tenant),
                None,
                &email_no_idem,
                SecretString::new("12345678".to_owned()),
                ip_no_idem,
            );
            assert!(block_on(pending.send(&worker, &attempts_no_idem, &one_time_no_idem)).unwrap());
        }
        let fourth_no_idem = PendingAddressCodeMail::from_parts(
            MailPlace::root(tenant),
            None,
            &email_no_idem,
            SecretString::new("12345678".to_owned()),
            ip_no_idem,
        );
        assert!(matches!(
            block_on(fourth_no_idem.send(&worker, &attempts_no_idem, &one_time_no_idem)),
            Err(AuthError::RateLimited { .. })
        ));

        assert_eq!(worker.sent(), 3);

        // 3. `send()` must charge each bucket exactly once per send (no double-charge).
        let email_send = Email::parse("send-unit@delivery.test").unwrap();
        let ip_send = "198.51.100.3";
        let attempts_send = TestAttemptCounter::default();
        let one_time_send = TestOneTimeRecords::default();
        let mailer = TestMailer::new();
        let limits_send = stranger_email_code_limits(&email_target_hash(&email_send), ip_send);

        for i in 0..3 {
            let (pending, hash) = pending_with_idem(
                tenant,
                &email_send,
                ip_send,
                &format!("send-{i}"),
                &format!("eotp_send_{i}"),
                now,
                &one_time_send,
            );
            assert!(block_on(pending.send(&mailer, &attempts_send, &one_time_send)).unwrap());
            assert!(one_time_send.start_record(&hash).unwrap().delivered);
        }
        assert_eq!(mailer.sent(), 3);
        for (bucket, _) in &limits_send {
            assert_eq!(
                attempts_send.count(bucket),
                3,
                "send must not double-charge bucket {bucket}"
            );
        }
        let (fourth_send, _) = pending_with_idem(
            tenant,
            &email_send,
            ip_send,
            "send-3",
            "eotp_send_3",
            now,
            &one_time_send,
        );
        assert!(matches!(
            block_on(fourth_send.send(&mailer, &attempts_send, &one_time_send)),
            Err(AuthError::RateLimited { .. })
        ));
    }

    #[test]
    fn send_cas_rejects_stale_and_racing_replacements() {
        let worker = TestMailer::new();
        let tenant = Uuid::now_v7();
        let now = Utc::now();
        let email = Email::parse("cas-unit@delivery.test").unwrap();
        let ip = "198.51.100.4";
        let limits = stranger_email_code_limits(&email_target_hash(&email), ip);

        // 1. Missing record fails closed without inserting or burning limits.
        let attempts = TestAttemptCounter::default();
        let one_time = TestOneTimeRecords::default();
        let missing_hash = idempotency_hash(tenant, "rolled-back").unwrap();
        let missing = PendingAddressCodeMail::from_parts(
            MailPlace::root(tenant),
            None,
            &email,
            SecretString::new("12345678".to_owned()),
            ip,
        )
        .with_idempotency_delivery(
            tenant,
            missing_hash.clone(),
            "eotp_missing".to_owned(),
            now,
            now + EMAIL_CODE_TTL,
        );
        assert!(matches!(
            block_on(missing.send(&worker, &attempts, &one_time)),
            Err(AuthError::Conflict(_))
        ));
        assert!(one_time.start_record(&missing_hash).is_none());
        for (bucket, _) in &limits {
            assert_eq!(attempts.count(bucket), 0);
        }

        // 2. Stale attempt returns Ok(false) without overwriting newer challenge_id or burning limits.
        let (first, key_hash) =
            pending_with_idem(tenant, &email, ip, "idem-1", "eotp_1", now, &one_time);
        let (second, _) = pending_with_idem(tenant, &email, ip, "idem-1", "eotp_2", now, &one_time);
        assert!(!block_on(first.send(&worker, &attempts, &one_time)).unwrap());
        let stored = one_time.start_record(&key_hash).unwrap();
        assert_eq!(stored.challenge_id, "eotp_2");
        assert!(!stored.delivered);
        for (bucket, _) in &limits {
            assert_eq!(attempts.count(bucket), 0);
        }

        // 3. Concurrent replacement BETWEEN read_value and compare_and_swap_value:
        //    `first_race` loses CAS, returns Ok(false), leaves `eotp_race_2` intact, and gives back limits.
        let (first_race, race_hash) = pending_with_idem(
            tenant,
            &email,
            ip,
            "idem-race",
            "eotp_race_1",
            now,
            &one_time,
        );
        let replacement_record = AddressCodeStartRecord {
            challenge_id: "eotp_race_2".to_owned(),
            target_hash: email_target_hash(&email),
            expires_at: now + EMAIL_CODE_TTL,
            delivered: false,
        };
        let replacement_val = OneTimeValue {
            kind: ADDRESS_CODE_START_KIND,
            id_hash: race_hash.clone(),
            tenant_id: tenant,
            person_id: None,
            payload: serde_json::to_value(&replacement_record).unwrap(),
            expires_at: replacement_record.expires_at,
        };
        let race_key = (ADDRESS_CODE_START_KIND.to_owned(), race_hash.clone());
        one_time.set_on_read_once(move |rows| {
            rows.insert(race_key.clone(), replacement_val.clone());
        });
        assert!(!block_on(first_race.send(&worker, &attempts, &one_time)).unwrap());
        assert_eq!(worker.sent(), 0);
        let after_race = one_time.start_record(&race_hash).unwrap();
        assert_eq!(after_race.challenge_id, "eotp_race_2");
        assert!(!after_race.delivered);
        for (bucket, _) in &limits {
            assert_eq!(
                attempts.count(bucket),
                0,
                "lost CAS must give back bucket {bucket}"
            );
        }

        // 4. Slow `send()` whose MailSender runs while a retry replaces the row with a newer
        //    delivered challenge_id must never overwrite the newer record.
        let one_time_arc = Arc::new(TestOneTimeRecords::default());
        let (slow_first, slow_hash) = pending_with_idem(
            tenant,
            &email,
            ip,
            "idem-slow",
            "eotp_slow_1",
            now,
            one_time_arc.as_ref(),
        );
        let store_for_hook = Arc::clone(&one_time_arc);
        let slow_hash_for_hook = slow_hash.clone();
        let email_hash = email_target_hash(&email);
        let mailer = TestMailer::with_on_send_once(move || {
            store_for_hook.insert_start_record(
                tenant,
                &slow_hash_for_hook,
                &AddressCodeStartRecord {
                    challenge_id: "eotp_slow_2".to_owned(),
                    target_hash: email_hash.clone(),
                    expires_at: now + EMAIL_CODE_TTL,
                    delivered: true,
                },
            );
        });
        assert!(block_on(slow_first.send(&mailer, &attempts, one_time_arc.as_ref())).unwrap());
        let preserved = one_time_arc.start_record(&slow_hash).unwrap();
        assert_eq!(preserved.challenge_id, "eotp_slow_2");
        assert!(preserved.delivered);
        for (bucket, _) in &limits {
            assert_eq!(attempts.count(bucket), 1, "sent mail must stay charged");
        }

        // And the legitimate `second` attempt marks delivered cleanly.
        assert!(block_on(second.send(&worker, &attempts, &one_time)).unwrap());
        let delivered = one_time.start_record(&key_hash).unwrap();
        assert_eq!(worker.sent(), 1);
        assert_eq!(delivered.challenge_id, "eotp_2");
        assert!(delivered.delivered);
    }
}
