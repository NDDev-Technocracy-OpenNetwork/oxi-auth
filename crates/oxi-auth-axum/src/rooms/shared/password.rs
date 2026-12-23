//! The check of a password a known person chooses.

use oxi_auth_core::AuthResult;
use oxi_auth_core::password::{AdmittedPassword, PasswordEnrollmentContext};
use oxi_auth_core::ports::{ContactStore, MembershipStore, PeopleStore};
use oxi_auth_core::rights::MembershipStatus;
use oxi_auth_core::secret::SecretString;
use uuid::Uuid;

use crate::state::AuthRouterState;

/// Put the new password of this person through the gate: it must not be made of their own name,
/// address, or phone number.
pub(crate) async fn admit_new_password(
    state: &AuthRouterState,
    person_id: Uuid,
    password: &SecretString,
) -> AuthResult<AdmittedPassword> {
    let person = state.people.find_person(person_id).await?;
    let contacts = state.contacts.contacts_of(person_id).await?;
    let mut contextual_terms: Vec<&str> = contacts
        .iter()
        .map(|stored| stored.contact.entered())
        .collect();
    contextual_terms.extend(person.iter().filter_map(|p| p.display_name.as_deref()));
    contextual_terms.push(&state.service_name);
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: is_second_factor_enforced(state, person_id).await?,
        contextual_terms,
    };
    state.password_gate.admit(password, &ctx).await
}

/// The password opens every organization of the person, so one that does not ask for a second
/// factor decides.
async fn is_second_factor_enforced(state: &AuthRouterState, person_id: Uuid) -> AuthResult<bool> {
    let mut is_enforced = false;
    for membership in state.memberships.memberships_of(person_id).await? {
        if membership.status == MembershipStatus::Ended {
            continue;
        }
        let member = state
            .memberships
            .find_member(membership.tenant_id, person_id)
            .await?;
        if !member.is_some_and(|member| member.requires_second_factor) {
            return Ok(false);
        }
        is_enforced = true;
    }
    Ok(is_enforced)
}

/// Whether the password of this sign-in is in the list of breached ones. It never blocks: a lookup
/// that could not run only leaves the person without the advice.
pub(crate) async fn has_leaked(state: &AuthRouterState, password: &SecretString) -> bool {
    match state.password_gate.is_breached(password).await {
        Ok(leaked) => leaked,
        Err(_) => {
            tracing::warn!(
                name: "password_advice_unavailable",
                target: "oxi_auth.passwords",
                error_category = "config",
                "a password could not be looked up among the breached ones after a sign-in"
            );
            false
        }
    }
}
