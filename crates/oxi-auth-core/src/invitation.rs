//! An invitation to a place of an organization.
//!
//! The address and the language are kept only while the letter can still be answered. An accepted,
//! revoked, or expired invitation remembers who invited whom, and no address.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::contact::{Contact, ContactKind, Email};
use crate::error::{AuthError, AuthResult};
use crate::one_time::one_time_record;
use crate::people::{Member, ProvedContact};
use crate::secret::{SecretString, domain_hash_hex, random_base64url};

const TOKEN_HASH_CONTEXT: &str = "oxi-auth.invitation.v1";
/// 256 random bits: the token alone lets a person in.
const TOKEN_BYTES: usize = 32;

/// A new token for the letter and the digest to store.
pub fn new_invitation_token() -> (SecretString, String) {
    let token = random_base64url(TOKEN_BYTES);
    let hash = hash_invitation_token(&token);
    (SecretString::new(token), hash)
}

pub fn hash_invitation_token(token: &str) -> String {
    domain_hash_hex(TOKEN_HASH_CONTEXT, token.trim().as_bytes())
}

/// An invitation to be written. The caller has checked that the author may give these roles at
/// this place.
#[derive(Clone)]
pub struct NewInvitation {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub email: Email,
    /// Language of the letter, for example `kk`.
    pub locale: Option<String>,
    /// Given at the place when the invitation is accepted. Never the role of the owner.
    pub role_id: Uuid,
    /// Whether the invited person's membership requires a second factor.
    pub requires_second_factor: bool,
    /// From [`new_invitation_token`].
    pub token_hash: String,
    /// The membership of the author in the same organization.
    pub invited_by: Uuid,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for NewInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewInvitation")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// An invitation that can still be accepted.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenInvitation {
    pub id: Uuid,
    pub place_id: Uuid,
    /// As the author has typed it.
    pub email: String,
    pub locale: Option<String>,
    pub role_id: Uuid,
    pub requires_second_factor: bool,
    pub invited_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OpenInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenInvitation")
            .field("id", &self.id)
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Where the letter of an open invitation went. Whoever brings its token has read that letter.
///
/// It is good only in the transaction that accepts the invitation and creates the person.
#[derive(Clone, PartialEq, Eq)]
pub struct InvitedAddress(Email);

impl InvitedAddress {
    /// The address as the invitation keeps it.
    pub fn from_stored(entered: &str) -> AuthResult<Self> {
        Email::parse(entered)
            .map(Self)
            .map_err(|e| AuthError::Serialization(e.to_string()))
    }

    /// The contact as proved when the letter went to exactly this address. Any other one stays
    /// what somebody has typed.
    #[must_use]
    pub fn proves(&self, contact: &Contact, now: DateTime<Utc>) -> Option<ProvedContact> {
        let is_same = contact.kind() == ContactKind::Email && contact.key() == self.0.key();
        is_same.then(|| ProvedContact::new(contact.clone(), now))
    }
}

impl fmt::Debug for InvitedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitedAddress([REDACTED])")
    }
}

/// An open invitation read without consuming it.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedInvitation {
    pub id: Uuid,
    pub place_id: Uuid,
    pub role_id: Uuid,
    pub requires_second_factor: bool,
    pub email: Email,
    pub locale: Option<String>,
    pub invited_by: Uuid,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for CheckedInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckedInvitation")
            .field("id", &self.id)
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Result of accepting an invitation.
///
/// If the author of the invitation lost the right to grant its role before acceptance, the person
/// is still admitted to the organization without that role (`role_granted = false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedInvitation {
    pub member: Member,
    pub invitation_id: Uuid,
    pub place_id: Uuid,
    pub role_id: Uuid,
    pub role_granted: bool,
}

/// Server-side unfinished registration state linked to an open invitation.
///
/// Stored in PostgreSQL (`one_time_values`), keyed by the invitation id (never exposed to
/// unauthenticated callers; reached only after presenting the 256-bit invitation token). Survives
/// closing the client application and restarting the server. Never stores passwords.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationDraft {
    /// Invitation id (the lookup key inside `one_time_values`).
    pub invitation_id: String,
    pub tenant_id: Uuid,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub requires_second_factor: bool,
    pub created_at_counter: bool,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

one_time_record!(
    RegistrationDraft,
    "registration_draft",
    invitation_id,
    |_record| None
);

impl RegistrationDraft {
    /// Key of the stored draft for a given invitation id.
    #[must_use]
    pub fn id_hash(invitation_id: Uuid) -> String {
        crate::one_time::record_hash::<Self>(&invitation_id.to_string())
    }
}

impl fmt::Debug for RegistrationDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationDraft")
            .field("tenant_id", &self.tenant_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("created_at_counter", &self.created_at_counter)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Server-side unfinished onboarding state created at the counter without a starting role.
///
/// Keyed by the hash of the 256-bit secret link token sent to the person's email. Never overwrites
/// an existing account or verified contact.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterDraft {
    /// Hash of the raw token sent in the confirmation link.
    pub token_hash: String,
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub requires_second_factor: bool,
    pub invited_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

one_time_record!(CounterDraft, "counter_draft", token_hash, |_record| None);

impl CounterDraft {
    /// Key of the stored counter onboarding draft for a given token hash.
    #[must_use]
    pub fn id_hash(token_hash: &str) -> String {
        crate::one_time::record_hash::<Self>(token_hash)
    }

    /// The address the letter went to, ready to prove the contact at acceptance.
    pub fn address(&self) -> AuthResult<InvitedAddress> {
        InvitedAddress::from_stored(&self.email)
    }
}

impl fmt::Debug for CounterDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CounterDraft")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("place_id", &self.place_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contact::DefaultCountry;

    #[test]
    fn the_letter_proves_its_own_address_only() {
        let now = Utc::now();
        let invited = InvitedAddress::from_stored("Dana@Example.org").unwrap();
        let proves = |text: &str| {
            let country: DefaultCountry = "KZ".parse().unwrap();
            invited.proves(&Contact::parse(text, country).unwrap(), now)
        };
        // As the person types it now, not as the author did.
        let proved = proves("dana@example.org").unwrap();
        assert_eq!(proved.contact().entered(), "dana@example.org");
        for other in ["dana@example.com", "dan@example.org", "+1 202 555 0100"] {
            assert_eq!(proves(other), None, "{other}");
        }
        assert!(!format!("{invited:?}").contains("Dana"));
    }
}
