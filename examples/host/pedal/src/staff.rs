//! The first employee. Everybody else is invited or hired by somebody who may do it.

use chrono::Utc;
use oxi_auth_core::contact::Email;
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{Member, NewContact, NewMembership, NewName, NewPerson, StartingRole};
use oxi_auth_core::ports::{AsyncPasswordHasher, PeopleStore};
use oxi_auth_core::secret::SecretString;
use oxi_auth_providers::TokioPasswordHasher;
use uuid::Uuid;

use crate::database::Database;
use crate::error::RentalError;

/// Run once by the operator, never from a route: it trusts the address and gives every right.
pub async fn first_owner(
    db: &Database,
    company: Uuid,
    passwords: &PasswordGate,
    address: &str,
    name: &str,
    password: &SecretString,
) -> Result<Member, RentalError> {
    let context = PasswordEnrollmentContext {
        mfa_enforced: true,
        contextual_terms: vec![address, name, "pedal"],
    };
    let password = passwords.admit(password, &context).await?;
    let hash = TokioPasswordHasher::default_owasp()
        .hash_new_password(password)
        .await?;
    let now = Utc::now();
    let owner = NewPerson {
        display_name: Some(NewName {
            text: name.to_owned(),
            confirmed: true,
        }),
        locale: None,
        contacts: vec![NewContact::imported(Email::parse(address)?.into(), now)],
        password_hash: Some(SecretString::new(hash)),
    };
    let membership = NewMembership {
        tenant_id: company,
        requires_second_factor: true,
        role: Some(StartingRole::OwnerByServer),
    };
    Ok(db.staff.create_member(owner, membership, now).await?)
}
