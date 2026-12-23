//! Accounts at external providers: what a sign-in through one brings, and what it leads to.

use std::fmt;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::contact::Email;
use crate::oauth::OAuthProviderKind;
use crate::people::{EntranceUse, Member};

/// An account at an external provider. The issuer and the subject name one person in the whole
/// project, whatever organization they came to. An email never does.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalAccount {
    pub provider_kind: OAuthProviderKind,
    pub issuer: String,
    pub subject: String,
}

impl fmt::Debug for ExternalAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAccount")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// Who changes their own ways to sign in, and where they are signed in while doing it. The change
/// works everywhere, and the audit log of this organization keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonHere {
    pub person_id: Uuid,
    pub tenant_id: Uuid,
    pub session: Option<Uuid>,
}

/// An external account currently linked to a person, with its row ID, usage, and link time.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkedExternalAccount {
    pub id: Uuid,
    pub provider_kind: OAuthProviderKind,
    pub issuer: String,
    pub subject: String,
    pub used_for: EntranceUse,
    pub linked_at: DateTime<Utc>,
    /// When this external account will be unlinked automatically under the 7-day grace rule.
    pub leaves_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for LinkedExternalAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkedExternalAccount")
            .field("id", &self.id)
            .field("provider_kind", &self.provider_kind)
            .field("issuer", &self.issuer)
            .field("used_for", &self.used_for)
            .field("linked_at", &self.linked_at)
            .field("leaves_at", &self.leaves_at)
            .finish_non_exhaustive()
    }
}

/// Somebody has proved an external account and wants to sign in to an organization.
#[derive(Debug, Clone)]
pub struct ExternalVisit {
    pub tenant_id: Uuid,
    pub account: ExternalAccount,
    /// Digest of the invitation they came with. It is spent only when it lets them in.
    pub invitation: Option<String>,
    /// The person says the address of the provider used to belong to somebody else, whose account
    /// is not theirs. They get a new one, and an address that is taken stays unproved.
    pub is_new_person: bool,
    /// For a new person only.
    pub profile: ExternalProfile,
}

/// What the provider says about somebody. It never decides who they are.
#[derive(Clone, Default)]
pub struct ExternalProfile {
    /// Kept as a name the person has not confirmed.
    pub name: Option<String>,
    /// Kept as an address the person has not proved to us, unless they came with an invitation
    /// that went to exactly this one.
    pub email: Option<Email>,
    /// The provider vouches that the person reads this address. Only then may they learn that it
    /// belongs to an account here.
    pub email_verified: bool,
}

impl fmt::Debug for ExternalProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalProfile([REDACTED])")
    }
}

/// Who has signed in.
#[derive(Debug, Clone)]
pub struct ExternalSignIn {
    pub member: Member,
    /// This sign-in created the person.
    pub is_new: bool,
}
