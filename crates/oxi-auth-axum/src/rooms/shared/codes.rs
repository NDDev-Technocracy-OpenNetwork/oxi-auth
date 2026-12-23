//! Codes by email: how many letters go out, what is kept, and what the letter says.

use std::sync::Arc;

use chrono::{DateTime, Utc};
pub(crate) use oxi_auth_core::address_code::{
    EMAIL_CODE_TTL as CODE_TTL, email_target_hash, new_email_challenge_id as new_challenge_id,
};
use oxi_auth_core::address_code::{build_code_mail, ip_bucket_hash, stranger_email_code_limits};
use oxi_auth_core::audit::{AuditEntry, AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::contact::Email;
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::factors::{EmailOtpPurpose, generate_email_otp};
use oxi_auth_core::mail::{Language, MailKind, MailPlace, MailSender};
use oxi_auth_core::one_time::{CODE_ATTEMPTS, CodeChannel, CodeClaim, OneTimeCode, hash_code_id};
use oxi_auth_core::ports::{AttemptStore, OneTimeStore, PlaceStore};
use oxi_auth_core::rate_limit::{CountKey, RateLimitPolicy};
use oxi_auth_core::secret::domain_hash_hex;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::ClientDevice;
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::state::AuthRouterState;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Letter {
    /// Sent before the answer, so the client learns about a mail server that is down.
    BeforeTheAnswer,
    /// For a client who must not learn from the time of the answer that the address is known.
    AfterTheAnswer,
    /// Nobody has this address. Everything else happens as if somebody had.
    None,
}

/// A code to be sent. Public requests and password-backed second steps have different scopes.
pub(crate) struct CodeOrder<'a> {
    pub(crate) tenant_id: Uuid,
    /// The place whose name the letter comes in.
    pub(crate) place_id: Uuid,
    /// Whose address it is, if it has an owner.
    pub(crate) person_id: Option<Uuid>,
    pub(crate) email: &'a Email,
    pub(crate) purpose: EmailOtpPurpose,
    pub(crate) claim: Option<CodeClaim>,
    pub(crate) kind: MailKind,
    pub(crate) language: Option<Language>,
    pub(crate) letter: Letter,
    /// A device the person has used has letters of its own. `None` where the address is not theirs
    /// yet.
    pub(crate) device: Option<&'a ClientDevice>,
    pub(crate) client_ip: &'a str,
    pub(crate) route_template: &'static str,
    pub(crate) now: DateTime<Utc>,
}

impl CodeOrder<'_> {
    /// Count the letter, keep the code, and send it. Returns the number the client checks the code
    /// with.
    pub(crate) async fn send(self, state: &AuthRouterState) -> Result<String, HttpAuthError> {
        self.send_with_audit(state, None).await
    }

    /// Like [`Self::send`], storing `extra_audit` atomically in the same transaction as the
    /// one-time code when present.
    pub(crate) async fn send_with_audit(
        self,
        state: &AuthRouterState,
        extra_audit: Option<AuditEntry>,
    ) -> Result<String, HttpAuthError> {
        let challenge_id = new_challenge_id();
        self.send_as_with_audit(state, &challenge_id, extra_audit)
            .await?;
        Ok(challenge_id)
    }

    /// [`Self::send`] for a client who already has the number of the code.
    pub(crate) async fn send_as(
        self,
        state: &AuthRouterState,
        challenge_id: &str,
    ) -> Result<(), HttpAuthError> {
        self.send_as_with_audit(state, challenge_id, None).await
    }

    async fn send_as_with_audit(
        self,
        state: &AuthRouterState,
        challenge_id: &str,
        extra_audit: Option<AuditEntry>,
    ) -> Result<(), HttpAuthError> {
        let sender = state.mail_sender.as_ref().ok_or_else(|| {
            AuthError::StoreUnavailable("mail sender is not configured".to_owned())
        })?;
        let sender = Arc::clone(sender);
        let place = mail_place(state, self.tenant_id, self.place_id).await?;
        let target_hash = email_target_hash(self.email);
        self.limit(state, &target_hash).await?;

        // Also for an unknown address: the work is the same, and nobody will learn the code.
        let (code, code_hash) = generate_email_otp(
            self.tenant_id,
            &target_hash,
            self.purpose,
            state.pseudonym_salt.expose_secret().as_bytes(),
        );
        let issued = OneTimeCode {
            id_hash: hash_code_id(challenge_id),
            tenant_id: self.tenant_id,
            person_id: self.person_id,
            channel: CodeChannel::Email,
            purpose: self.purpose.into(),
            claim: self.claim,
            target_hash,
            code_hash,
            attempts_left: CODE_ATTEMPTS,
            expires_at: self
                .now
                .checked_add_signed(CODE_TTL)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        };
        if let Some(audit) = extra_audit {
            state
                .one_time
                .put_code_with_audit(issued, audit, self.now)
                .await?;
        } else {
            state.one_time.put_code(issued, self.now).await?;
        }
        record_audit_and_telemetry(
            state,
            AuthAuditEvent::new(
                self.tenant_id,
                AuthAuditAction::EmailOtpIssued,
                AuditOutcome::Success,
                self.now,
            ),
            self.route_template,
            "2xx",
        )
        .await;

        let mail = build_code_mail(place, self.language, self.kind, self.email, code);
        match self.letter {
            Letter::BeforeTheAnswer => sender.send(&mail).await.map_err(AuthError::from)?,
            Letter::AfterTheAnswer => {
                state.background.start(async move {
                    // The sender itself writes to the journal why a letter was not sent.
                    let _ = sender.send(&mail).await;
                });
            }
            Letter::None => {}
        }
        Ok(())
    }

    /// Strangers must not be able to use up the letters of the owner: a known device has its own
    /// burst and shared daily budget, an authenticated owner proving their own contact gets an
    /// isolated quota, and each unknown network is capped per 15 minutes and per day before
    /// touching the shared daily cap for unknown devices.
    async fn limit(&self, state: &AuthRouterState, email_hash: &str) -> Result<(), HttpAuthError> {
        if let (
            Some(person),
            Some(CodeClaim::EmailSecondStep {
                source_hash,
                known_device,
                ..
            }),
        ) = (self.person_id, &self.claim)
        {
            return self
                .limit_second_step(state, person, email_hash, source_hash, *known_device)
                .await;
        }
        let known_device = match (self.person_id, self.device) {
            (Some(person), Some(device)) => {
                device.recognise(state, person, DeviceLevel::FirstStep, self.now)?
            }
            _ => None,
        };
        let limits = match known_device {
            Some(device) => vec![
                (
                    format!("email_code_device:{email_hash}:{device}"),
                    RateLimitPolicy::email_code_known_device(),
                ),
                (
                    format!("email_code_known_day:{email_hash}"),
                    RateLimitPolicy::email_code_known_day(),
                ),
            ],
            None => match (self.person_id, &self.claim) {
                (Some(person), Some(CodeClaim::Contact(_))) => vec![
                    (
                        format!("email_code_owner:{person}:{email_hash}"),
                        RateLimitPolicy::email_code_known_device(),
                    ),
                    (
                        format!("email_code_owner_day:{person}:{email_hash}"),
                        RateLimitPolicy::email_code_day(),
                    ),
                ],
                _ => stranger_email_code_limits(email_hash, self.client_ip).into(),
            },
        };
        let tenant = Some(self.tenant_id);
        for (bucket, policy) in limits {
            enforce_rate_limit(
                state,
                &bucket,
                policy,
                tenant,
                self.route_template,
                self.now,
            )
            .await?;
        }
        Ok(())
    }

    /// A completed step still counts against its place, the person and the daily address budget.
    /// Switching places cannot multiply the number of unanswered requests from one source.
    async fn limit_second_step(
        &self,
        state: &AuthRouterState,
        person: Uuid,
        email_hash: &str,
        source: &str,
        known: bool,
    ) -> Result<(), HttpAuthError> {
        let place = self.place_id;
        let tenant = self.tenant_id;
        let burst = if known {
            RateLimitPolicy::email_code_known_device()
        } else {
            RateLimitPolicy::email_code_network()
        };
        let mut limits = vec![(format!("mfa_mail_place:{tenant}:{place}:{source}"), burst)];
        if !known {
            limits.push((
                format!("mfa_mail_place_day:{tenant}:{place}:{source}"),
                RateLimitPolicy::email_code_network_day(),
            ));
        }
        limits.push((format!("mfa_mail_pending:{source}"), burst));
        if !known {
            limits.push((
                format!("mfa_mail_pending_day:{source}"),
                RateLimitPolicy::email_code_network_day(),
            ));
        }
        limits.push((
            format!("mfa_mail_person_day:{person}"),
            RateLimitPolicy::email_code_day(),
        ));
        limits.push(if known {
            (
                format!("email_code_known_day:{email_hash}"),
                RateLimitPolicy::email_code_known_day(),
            )
        } else {
            (
                format!("email_code_day:{email_hash}"),
                RateLimitPolicy::email_code_day(),
            )
        });
        for (index, (bucket, policy)) in limits.iter().enumerate() {
            if let Err(error) = enforce_rate_limit(
                state,
                bucket,
                *policy,
                Some(tenant),
                self.route_template,
                self.now,
            )
            .await
            {
                // No code has been stored or sent. A refusal at a shared limit must not
                // spend the allowance of another place. Keep request and failure counts.
                for (reserved, _) in &limits[..index] {
                    let _ = state.attempts.give_back(CountKey::recent(reserved)).await;
                }
                return Err(error);
            }
        }
        Ok(())
    }
}

/// Only called after the first step was proved and the server chose the recipient and place.
pub(crate) fn second_step_claim(
    state: &AuthRouterState,
    challenge: &oxi_auth_core::totp::MfaChallengeRecord,
    place: Uuid,
    email: &Email,
    device: &ClientDevice,
    client_ip: &str,
    now: DateTime<Utc>,
) -> AuthResult<CodeClaim> {
    let known = device.recognise(state, challenge.person_id, DeviceLevel::FirstStep, now)?;
    let source = match known {
        Some(id) => format!("device:{id}"),
        None => format!("network:{}", ip_bucket_hash(client_ip)),
    };
    Ok(CodeClaim::EmailSecondStep {
        sign_in_hash: hash_code_id(&challenge.challenge_id),
        place,
        source_hash: domain_hash_hex(
            "oxi-auth.mfa-mail-source.v1",
            format!("{}:{source}", email_target_hash(email)).as_bytes(),
        ),
        known_device: known.is_some(),
    })
}

/// Only the single winner of code verification can release the original unanswered slot.
pub(crate) async fn confirm_delivery(state: &AuthRouterState, claim: &CodeClaim) -> AuthResult<()> {
    if let CodeClaim::EmailSecondStep {
        source_hash,
        known_device,
        ..
    } = claim
    {
        state
            .attempts
            .give_back(CountKey::recent(&format!("mfa_mail_pending:{source_hash}")))
            .await?;
        if !known_device {
            state
                .attempts
                .give_back(CountKey::recent(&format!(
                    "mfa_mail_pending_day:{source_hash}"
                )))
                .await?;
        }
    }
    Ok(())
}

/// A letter comes from the place of the site: its sender, its texts and its language.
pub(crate) async fn mail_place(
    state: &AuthRouterState,
    tenant_id: Uuid,
    place_id: Uuid,
) -> AuthResult<MailPlace> {
    let root = MailPlace::root(tenant_id);
    if place_id == tenant_id {
        return Ok(root);
    }
    let path = state.places.path_of(tenant_id, place_id).await?;
    // The root of the tree has the id of the organization and stands first.
    let below = path.unwrap_or_default().into_iter().skip(1);
    Ok(below.fold(root, MailPlace::child))
}
