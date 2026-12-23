//! A code for somebody the room has already found: at the second step, or by a name the project has
//! given them. The room knows the person, and only the module chooses the address.

use chrono::{DateTime, Utc};
use oxi_auth_core::AuthResult;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::factors::EmailOtpPurpose;
use oxi_auth_core::mail::Language;
use oxi_auth_core::one_time::CodeClaim;
use oxi_auth_core::people::{EntranceUse, Member, StoredContact};
use oxi_auth_core::ports::ContactStore;
use oxi_auth_core::secret::ct_eq_str;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::ClientDevice;
use crate::rooms::shared::codes::{CodeOrder, Letter, email_target_hash, new_challenge_id};
use crate::state::AuthRouterState;

pub(crate) struct MemberCode<'a> {
    pub(crate) member: &'a Member,
    /// The place whose name the letter comes in.
    pub(crate) place_id: Uuid,
    pub(crate) purpose: EmailOtpPurpose,
    pub(crate) claim: Option<CodeClaim>,
    /// Without one the letter is in the language of the person.
    pub(crate) language: Option<Language>,
    pub(crate) letter: Letter,
    pub(crate) device: &'a ClientDevice,
    pub(crate) client_ip: &'a str,
    pub(crate) route_template: &'static str,
    pub(crate) now: DateTime<Utc>,
}

impl MemberCode<'_> {
    /// The caller has checked that the member is active and chosen the address with
    /// [`main_email`]. Each room has its own refusal when that address is missing.
    pub(crate) async fn send(
        self,
        state: &AuthRouterState,
        email: &Email,
    ) -> Result<String, HttpAuthError> {
        let challenge_id = new_challenge_id();
        self.send_to(state, email, &challenge_id).await?;
        Ok(challenge_id)
    }

    /// [`Self::send`] to an address from [`main_email`], for a room that has already told the
    /// client the number of the code.
    pub(crate) async fn send_to(
        self,
        state: &AuthRouterState,
        email: &Email,
        challenge_id: &str,
    ) -> Result<(), HttpAuthError> {
        let own = || self.member.locale.as_ref()?.parse().ok();
        CodeOrder {
            tenant_id: self.member.tenant_id,
            place_id: self.place_id,
            person_id: Some(self.member.person_id),
            email,
            purpose: self.purpose,
            claim: self.claim,
            kind: self.purpose.into(),
            language: self.language.or_else(own),
            letter: self.letter,
            device: Some(self.device),
            client_ip: self.client_ip,
            route_template: self.route_template,
            now: self.now,
        }
        .send_as(state, challenge_id)
        .await
    }
}

/// The main email the person has proved and may sign in with.
pub(crate) async fn main_email(
    state: &AuthRouterState,
    person_id: Uuid,
) -> AuthResult<Option<Email>> {
    let contacts = state.contacts.contacts_of(person_id).await?;
    Ok(choose_email(contacts))
}

/// Whether `person_id` currently owns a proved sign-in email whose hash matches `target_hash`.
///
/// Checked when redeeming a code bound to an existing address (sign-in, second step, account
/// recovery, device confirmation) so removing or replacing an email immediately invalidates any
/// still-unexpired codes that were sent to the old address.
pub(crate) async fn has_sign_in_email(
    state: &AuthRouterState,
    person_id: Uuid,
    target_hash: &str,
) -> AuthResult<bool> {
    let contacts = state.contacts.contacts_of(person_id).await?;
    Ok(matches_sign_in_email(&contacts, target_hash))
}

fn matches_sign_in_email(contacts: &[StoredContact], target_hash: &str) -> bool {
    contacts.iter().any(|stored| {
        stored.verified_at.is_some()
            && stored.used_for == EntranceUse::SignIn
            && match &stored.contact {
                Contact::Email(email) => ct_eq_str(&email_target_hash(email), target_hash),
                _ => false,
            }
    })
}

fn choose_email(contacts: Vec<StoredContact>) -> Option<Email> {
    contacts
        .into_iter()
        .filter(|stored| {
            stored.is_primary
                && stored.verified_at.is_some()
                && stored.used_for == EntranceUse::SignIn
        })
        .find_map(|stored| match stored.contact {
            Contact::Email(email) => Some(email),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use oxi_auth_core::contact::Phone;

    use super::*;

    fn stored(
        contact: Contact,
        proved: bool,
        primary: bool,
        used_for: EntranceUse,
    ) -> StoredContact {
        StoredContact {
            id: Uuid::now_v7(),
            person_id: Uuid::nil(),
            contact,
            verified_at: proved.then(Utc::now),
            is_primary: primary,
            used_for,
            leaves_at: None,
        }
    }

    #[test]
    fn a_code_goes_only_to_the_proved_main_address() {
        let email = |name: &str| Email::parse(&format!("{name}@example.org")).unwrap();
        let phone = Phone::parse("+1 202 555 0100", "KZ".parse().unwrap()).unwrap();
        let mut contacts = vec![
            stored(phone.into(), true, true, EntranceUse::SignIn),
            stored(email("typed").into(), false, false, EntranceUse::SignIn),
            stored(email("second").into(), true, false, EntranceUse::SignIn),
            stored(email("merged").into(), true, true, EntranceUse::Former),
        ];
        assert_eq!(choose_email(contacts.clone()), None);
        contacts.push(stored(
            email("main").into(),
            true,
            true,
            EntranceUse::SignIn,
        ));
        assert_eq!(choose_email(contacts), Some(email("main")));
    }

    #[test]
    fn matches_only_proved_sign_in_emails() {
        let email = |name: &str| Email::parse(&format!("{name}@example.org")).unwrap();
        let contacts = vec![
            stored(email("typed").into(), false, false, EntranceUse::SignIn),
            stored(email("second").into(), true, false, EntranceUse::SignIn),
            stored(email("merged").into(), true, true, EntranceUse::Former),
            stored(email("main").into(), true, true, EntranceUse::SignIn),
        ];
        assert!(!matches_sign_in_email(
            &contacts,
            &email_target_hash(&email("typed"))
        ));
        assert!(!matches_sign_in_email(
            &contacts,
            &email_target_hash(&email("merged"))
        ));
        assert!(!matches_sign_in_email(
            &contacts,
            &email_target_hash(&email("removed"))
        ));
        assert!(matches_sign_in_email(
            &contacts,
            &email_target_hash(&email("second"))
        ));
        assert!(matches_sign_in_email(
            &contacts,
            &email_target_hash(&email("main"))
        ));
    }
}
