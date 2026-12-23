//! One-time codes delivered to a phone: voice call first, then fallback SMS.
//!
//! No specific telephony vendor is bound here. Providers implement
//! [`PhoneSender`](crate::ports::PhoneSender) or compose primary and fallback channels via
//! [`PhoneChannelSender`](crate::ports::PhoneChannelSender).

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::contact::Phone;
use crate::error::{AuthError, AuthResult};
use crate::mail::{Language, MailPlace};
use crate::one_time::CodePurpose;
use crate::secret::SecretString;

/// Channel used to deliver a one-time phone code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum PhoneChannel {
    /// Flash-call or automated voice call (preferred lower-cost channel).
    VoiceCall,
    /// Fallback SMS when the voice call cannot be completed.
    Sms,
}

impl PhoneChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VoiceCall => "voice_call",
            Self::Sms => "sms",
        }
    }
}

impl fmt::Display for PhoneChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a successful phone code delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct PhoneDelivery {
    pub channel: PhoneChannel,
    /// `true` when the primary voice call failed or timed out and fallback SMS succeeded.
    pub fell_back: bool,
}

impl PhoneDelivery {
    pub const fn voice_call() -> Self {
        Self {
            channel: PhoneChannel::VoiceCall,
            fell_back: false,
        }
    }

    pub const fn sms_fallback() -> Self {
        Self {
            channel: PhoneChannel::Sms,
            fell_back: true,
        }
    }

    pub const fn sms() -> Self {
        Self {
            channel: PhoneChannel::Sms,
            fell_back: false,
        }
    }
}

/// Verified E.164 phone number of the person. `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct PhoneRecipient(String);

impl PhoneRecipient {
    /// The only normal way in: the caller has validated the number and normalized it to E.164.
    pub fn from_verified(phone: &Phone) -> Self {
        Self(phone.key().to_owned())
    }

    /// Build from an already normalized E.164 string (`+` followed by 4 to 15 ASCII digits).
    pub fn from_e164(number: impl Into<String>) -> AuthResult<Self> {
        let raw = number.into();
        let valid = raw.strip_prefix('+').is_some_and(|digits| {
            (4..=15).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        });
        if valid {
            Ok(Self(raw))
        } else {
            Err(AuthError::InvalidConfig(
                "phone recipient must be a valid E.164 number".to_owned(),
            ))
        }
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PhoneRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// One phone code delivery request. `Debug` redacts both the phone number and the code.
#[derive(Clone)]
pub struct PhoneMessage {
    /// Identifies this delivery request so a retry can be deduplicated upstream.
    pub id: Uuid,
    pub place: MailPlace,
    /// Language of the person for voice prompt or SMS text, if known.
    pub language: Option<Language>,
    pub purpose: CodePurpose,
    pub recipient: PhoneRecipient,
    pub code: SecretString,
    pub expires_in_minutes: i64,
}

impl fmt::Debug for PhoneMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneMessage")
            .field("id", &self.id)
            .field("place", &self.place)
            .field("language", &self.language)
            .field("purpose", &self.purpose)
            .field("recipient", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("expires_in_minutes", &self.expires_in_minutes)
            .finish()
    }
}

/// Why a phone code was not delivered. Carries no text from upstream providers, because telephony
/// gateways often echo the destination number in error bodies and this error goes to logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneError {
    /// The request is valid; retrying or falling back to SMS may succeed.
    Later {
        reason: PhoneDelay,
        /// Upstream HTTP or SIP status code, if the provider returned one.
        status: Option<u16>,
    },
    /// This channel refused the delivery.
    Never {
        reason: PhoneRefusal,
        status: Option<u16>,
    },
}

impl PhoneError {
    pub const fn later(reason: PhoneDelay) -> Self {
        Self::Later {
            reason,
            status: None,
        }
    }

    pub const fn never(reason: PhoneRefusal) -> Self {
        Self::Never {
            reason,
            status: None,
        }
    }

    /// Whether another channel (such as fallback SMS) may still deliver this message.
    ///
    /// A duplicate means the upstream provider already accepted this delivery id, so sending again
    /// on another channel would double-deliver.
    pub const fn allows_fallback(self) -> bool {
        !matches!(
            self,
            Self::Never {
                reason: PhoneRefusal::Duplicate,
                ..
            }
        )
    }
}

/// The caller cannot fix upstream telephony, and details must never leak to the client.
impl From<PhoneError> for AuthError {
    fn from(err: PhoneError) -> Self {
        Self::StoreUnavailable(err.to_string())
    }
}

impl fmt::Display for PhoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = match self {
            Self::Later { reason, status } => {
                write!(f, "phone delivery is delayed: {}", reason.as_str())?;
                status
            }
            Self::Never { reason, status } => {
                write!(f, "phone delivery was refused: {}", reason.as_str())?;
                status
            }
        };
        match status {
            Some(status) => write!(f, " (status {status})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for PhoneError {}

/// Transient or channel-level failure where retry or fallback to SMS may succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneDelay {
    /// No connection to the provider, or it broke.
    Unreachable,
    /// The attempt did not finish within its timeout.
    Timeout,
    /// The voice call rang out without an answer.
    NoAnswer,
    /// The line was busy or declined the call.
    Busy,
    /// The provider asked to slow down or try again later.
    Deferred,
    /// Provider credentials were rejected.
    Credentials,
    /// Provider balance or rate quota is exhausted.
    QuotaExceeded,
}

impl PhoneDelay {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Timeout => "timeout",
            Self::NoAnswer => "no_answer",
            Self::Busy => "busy",
            Self::Deferred => "deferred",
            Self::Credentials => "credentials",
            Self::QuotaExceeded => "quota_exceeded",
        }
    }
}

/// Permanent refusal from one telephony channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneRefusal {
    /// The number is invalid or unreachable on this channel.
    Recipient,
    /// This channel does not serve the destination country.
    UnsupportedCountry,
    /// This channel is not configured.
    NoChannel,
    /// The provider rejected the request payload or sender identity.
    Rejected,
    /// Another delivery with the same id has already been accepted.
    Duplicate,
}

impl PhoneRefusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recipient => "recipient",
            Self::UnsupportedCountry => "unsupported_country",
            Self::NoChannel => "no_channel",
            Self::Rejected => "rejected",
            Self::Duplicate => "duplicate",
        }
    }
}

/// Country and operator routing prefix of a normalized E.164 phone number, used solely as a hashed
/// anti-pumping rate-limit bucket key (never logged or stored raw).
///
/// Dropping the trailing 7 subscriber digits (with a floor of 4 characters including `+`) groups
/// sequential numbers within the same country and mobile operator block:
/// - `+7701XXXXXXX` -> `+7701`
/// - `+1415XXXXXXX` -> `+1415`
/// - `+99890XXXXXXX` -> `+99890`
pub fn phone_routing_prefix(phone: &Phone) -> &str {
    routing_prefix_from_e164(phone.key())
}

fn routing_prefix_from_e164(e164: &str) -> &str {
    let prefix_len = e164.len().saturating_sub(7).max(4).min(e164.len());
    e164.get(..prefix_len).unwrap_or(e164)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contact::DefaultCountry;

    #[test]
    fn debug_and_errors_hide_phone_and_code() {
        let us: DefaultCountry = "US".parse().unwrap();
        let phone = Phone::parse("+1 202 555 0100", us).unwrap();
        let message = PhoneMessage {
            id: Uuid::nil(),
            place: MailPlace::root(Uuid::nil()),
            language: Some("kk-KZ".parse().unwrap()),
            purpose: CodePurpose::SignIn,
            recipient: PhoneRecipient::from_verified(&phone),
            code: SecretString::new("87654321"),
            expires_in_minutes: 10,
        };
        let shown = format!("{message:?}");
        assert!(shown.starts_with("PhoneMessage"), "{shown}");
        for hidden in ["12025550100", "2025550100", "87654321"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
        let recipient_shown = format!("{:?}", message.recipient);
        assert_eq!(recipient_shown, "[REDACTED]");

        let err = PhoneError::Later {
            reason: PhoneDelay::Timeout,
            status: Some(504),
        };
        assert_eq!(
            err.to_string(),
            "phone delivery is delayed: timeout (status 504)"
        );
        assert!(err.allows_fallback());
        assert!(!PhoneError::never(PhoneRefusal::Duplicate).allows_fallback());
    }

    #[test]
    fn from_e164_validates_shape() {
        assert!(PhoneRecipient::from_e164("+12025550100").is_ok());
        for bad in [
            "",
            "12025550100",
            "+123",
            "+7701abc5678",
            "+1234567890123456",
        ] {
            assert!(PhoneRecipient::from_e164(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn routing_prefix_groups_country_and_operator_block() {
        // NANPA reserves 555-0100 through 555-0199 for fictional use.
        let us: DefaultCountry = "US".parse().unwrap();
        let p1 = Phone::parse("+1 202 555 0100", us).unwrap();
        let p2 = Phone::parse("+1 202 555 0101", us).unwrap();
        assert_eq!(phone_routing_prefix(&p1), "+1202");
        assert_eq!(phone_routing_prefix(&p2), "+1202");

        // Public mobile and fixed-line examples from rlibphonenumber 2.2.21
        // (PhoneNumberDesc.example_number in metadata.bin).
        let kz: DefaultCountry = "KZ".parse().unwrap();
        let mobile = Phone::parse("+77710009998", kz).unwrap();
        let fixed = Phone::parse("+77123456789", kz).unwrap();
        assert_eq!(phone_routing_prefix(&mobile), "+7771");
        assert_eq!(phone_routing_prefix(&fixed), "+7712");

        assert_eq!(routing_prefix_from_e164("+12025550102"), "+1202");
        assert_eq!(routing_prefix_from_e164("+998912345678"), "+99891");
        // Ofcom's mobile range for drama.
        assert_eq!(routing_prefix_from_e164("+447700900000"), "+44770");
        assert_eq!(routing_prefix_from_e164("+12345"), "+123");
    }
}
