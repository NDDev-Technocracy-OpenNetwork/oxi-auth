//! Trusted networks and computers.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AuthError, AuthResult};
use crate::secret::{SecretString, domain_hash_hex, random_base64url};

const TRUSTED_COMPUTER_HASH_CONTEXT: &str = "oxi-auth.trusted-computer.v1";
const TRUSTED_COMPUTER_PREFIX: &str = "oxi_tc_";

/// Longest supported inactivity period (10 years) for automatic trusted-computer expiration.
pub const MAX_TRUSTED_COMPUTER_IDLE_DAYS: u32 = 3_650;

/// A wider network is a mistake in the mask, not a place.
const SHORTEST_PREFIX: [u8; 2] = [8, 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PlaceError {
    #[error("a network is written like `203.0.113.0/24` or `2001:db8::/48`")]
    NotANetwork,
    #[error("the address has bits after the mask: check the mask")]
    BitsAfterMask,
    #[error("a network is at most /{0} wide")]
    TooWide(u8),
    /// The one who saves would not be able to come back.
    #[error("you would not be able to come back from where you are now")]
    LocksOutTheAuthor,
}

impl PlaceError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotANetwork => "invalid_network",
            Self::BitsAfterMask => "network_bits_after_mask",
            Self::TooWide(_) => "network_too_wide",
            Self::LocksOutTheAuthor => "locks_out_author",
        }
    }
}

/// Addresses with the same beginning. An IPv4 address inside IPv6 is the IPv4 one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

/// The address as a number whose highest bit is the first one, and how many bits it has.
fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)) << 96, 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

/// `prefix` is at least one: [`Network::from_str`] refuses wider networks.
const fn mask(prefix: u8) -> u128 {
    u128::MAX << (128 - prefix)
}

impl Network {
    pub fn contains(&self, address: IpAddr) -> bool {
        let (own, own_len) = bits(self.address);
        let (other, other_len) = bits(address.to_canonical());
        own_len == other_len && (own ^ other) & mask(self.prefix) == 0
    }
}

impl FromStr for Network {
    type Err = PlaceError;

    fn from_str(text: &str) -> Result<Self, PlaceError> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| PlaceError::NotANetwork)?;
        // A mask of the IPv6 form would mean something else in IPv4.
        if address != address.to_canonical() {
            return Err(PlaceError::NotANetwork);
        }
        let (number, len) = bits(address);
        let prefix = match prefix {
            None => len,
            Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                digits.parse().map_err(|_| PlaceError::NotANetwork)?
            }
            Some(_) => return Err(PlaceError::NotANetwork),
        };
        if prefix > len {
            return Err(PlaceError::NotANetwork);
        }
        let shortest = SHORTEST_PREFIX[usize::from(address.is_ipv6())];
        if prefix < shortest {
            return Err(PlaceError::TooWide(shortest));
        }
        if number & !mask(prefix) != 0 {
            return Err(PlaceError::BitsAfterMask);
        }
        Ok(Self { address, prefix })
    }
}

impl TryFrom<String> for Network {
    type Error = PlaceError;

    fn try_from(text: String) -> Result<Self, PlaceError> {
        text.parse()
    }
}

impl From<Network> for String {
    fn from(network: Network) -> Self {
        network.to_string()
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Where a request comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whereabouts {
    Trusted,
    /// Somewhere else, or nobody knows: a proxy that hides the address must not open the door.
    Elsewhere,
}

impl Whereabouts {
    /// The same question comes back with every refresh of a session: a computer may be carried
    /// away. A refusal there leaves the session open, the person may return.
    pub const fn lets_in(self, only_from_trusted: bool) -> bool {
        !only_from_trusted || matches!(self, Self::Trusted)
    }
}

/// What makes a place trusted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum TrustedPlaceRule {
    /// A trusted network or a trusted computer.
    #[default]
    Either,
    /// A trusted computer inside a trusted network.
    Both,
}

/// Networks of the project and of the organization together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedPlaces {
    pub networks: Vec<Network>,
    pub rule: TrustedPlaceRule,
}

impl TrustedPlaces {
    /// `known_computer`: the request comes from a computer the organization trusts and has not
    /// taken off the list.
    pub fn locate(&self, address: Option<IpAddr>, known_computer: bool) -> Whereabouts {
        let in_network =
            address.is_some_and(|address| self.networks.iter().any(|net| net.contains(address)));
        let is_trusted = match self.rule {
            TrustedPlaceRule::Either => known_computer || in_network,
            TrustedPlaceRule::Both => known_computer && in_network,
        };
        if is_trusted {
            Whereabouts::Trusted
        } else {
            Whereabouts::Elsewhere
        }
    }

    /// Whether these places may be saved from here. Whoever saves a list without their own address
    /// closes the door behind themselves, and usually behind everybody else.
    pub fn check_saving(
        &self,
        address: Option<IpAddr>,
        known_computer: bool,
    ) -> Result<(), PlaceError> {
        match self.locate(address, known_computer) {
            Whereabouts::Trusted => Ok(()),
            Whereabouts::Elsewhere => Err(PlaceError::LocksOutTheAuthor),
        }
    }
}

/// Active or revoked trusted network of an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedNetworkRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub network: Network,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Revocable trusted computer row of an organization (never stores the raw token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedComputerRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Generate a fresh high-entropy token for a trusted computer (`oxi_tc_<base64url>`).
pub fn generate_trusted_computer_token() -> SecretString {
    SecretString::new(format!("{TRUSTED_COMPUTER_PREFIX}{}", random_base64url(32)))
}

/// Domain-separated hash stored in `trusted_computer.token_hash` (the raw token is never persisted).
pub fn hash_trusted_computer_token(token: &str) -> String {
    domain_hash_hex(TRUSTED_COMPUTER_HASH_CONTEXT, token.as_bytes())
}

/// Validate and convert an idle trusted-computer expiration setting in days (`1..=3650`) into a
/// [`chrono::Duration`].
pub fn trusted_computer_idle_duration(days: u32) -> AuthResult<Duration> {
    if !(1..=MAX_TRUSTED_COMPUTER_IDLE_DAYS).contains(&days) {
        return Err(AuthError::InvalidConfig(format!(
            "trusted_computer_idle_days must be between 1 and {MAX_TRUSTED_COMPUTER_IDLE_DAYS}"
        )));
    }
    Ok(Duration::days(i64::from(days)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_computer_idle_duration_enforces_bounds() {
        assert!(matches!(
            trusted_computer_idle_duration(0),
            Err(AuthError::InvalidConfig(_))
        ));
        assert_eq!(
            trusted_computer_idle_duration(1).unwrap(),
            Duration::days(1)
        );
        assert_eq!(
            trusted_computer_idle_duration(365).unwrap(),
            Duration::days(365)
        );
        assert_eq!(
            trusted_computer_idle_duration(MAX_TRUSTED_COMPUTER_IDLE_DAYS).unwrap(),
            Duration::days(i64::from(MAX_TRUSTED_COMPUTER_IDLE_DAYS))
        );
        assert!(matches!(
            trusted_computer_idle_duration(MAX_TRUSTED_COMPUTER_IDLE_DAYS + 1),
            Err(AuthError::InvalidConfig(_))
        ));
        assert!(matches!(
            trusted_computer_idle_duration(u32::MAX),
            Err(AuthError::InvalidConfig(_))
        ));
    }
}
