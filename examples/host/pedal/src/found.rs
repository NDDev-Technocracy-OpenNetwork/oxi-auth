//! The operator chooses PEDAL_COMPANY_ID once and keeps it for retries and for serve.

use std::error::Error;

use chrono::Utc;
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::Email;
use oxi_auth_core::password::PasswordEnrollmentContext;
use oxi_auth_core::people::{NewContact, NewMembership, NewName, NewPerson, StartingRole};
use oxi_auth_core::ports::{AsyncPasswordHasher, NewOrganization};
use oxi_auth_core::secret::SecretString;
use oxi_auth_pg::store::{create_member, create_organization};
use oxi_auth_providers::TokioPasswordHasher;
use uuid::Uuid;

use crate::{connect, env, passwords};

async fn first_owner() -> Result<NewPerson, Box<dyn Error>> {
    let email = Email::parse(&env("PEDAL_FIRST_OWNER_EMAIL")?)?;
    let name = NewName::new(env("PEDAL_FIRST_OWNER_NAME")?, true)?;
    let password = std::fs::read_to_string(env("PEDAL_FIRST_OWNER_PASSWORD_FILE")?)?;
    let context = PasswordEnrollmentContext {
        mfa_enforced: true,
        contextual_terms: vec![email.entered(), &name.text, "pedal"],
    };
    let admitted = passwords()?
        .admit(&SecretString::new(password.trim_end()), &context)
        .await?;
    let hash = TokioPasswordHasher::default_owasp()
        .hash_new_password(admitted)
        .await?;
    Ok(NewPerson {
        display_name: Some(name),
        contacts: vec![NewContact::imported(email.into(), Utc::now())],
        password_hash: Some(SecretString::new(hash)),
        locale: None,
    })
}

fn company_error(error: AuthError) -> AuthError {
    match error {
        AuthError::Conflict(_) => AuthError::Conflict(
            "company already exists in at least one schema. Check both before proceeding".into(),
        ),
        other => other,
    }
}

pub(super) async fn run() -> Result<(), Box<dyn Error>> {
    let company: Uuid = env("PEDAL_COMPANY_ID")?.parse()?;
    let owner = first_owner().await?;
    let organization = |allow_self_signup| NewOrganization {
        tenant_id: company,
        kind: "company".to_owned(),
        name: "Pedal".to_owned(),
        allow_self_signup,
    };
    let membership = NewMembership {
        tenant_id: company,
        requires_second_factor: true,
        role: Some(StartingRole::OwnerByServer),
    };

    // Separate identity logins. Both inserts must succeed before either side commits.
    // An existing company, even one without an owner, is never ours to claim.
    let db = connect().await?;
    let mut riders = db.riders.db().identity_write().await?;
    let mut staff = db.staff.db().identity_write().await?;
    let now = Utc::now();
    create_organization(&mut riders, organization(true), now)
        .await
        .map_err(company_error)?;
    create_organization(&mut staff, organization(false), now)
        .await
        .map_err(company_error)?;
    create_member(&mut staff, owner, membership, now).await?;

    // Open self-signup only after the staff and their owner are durable.
    staff.commit().await?;
    riders.commit().await.map_err(
        |_| "staff and owner created. Check rider registration for the same PEDAL_COMPANY_ID",
    )?;
    println!("PEDAL_COMPANY_ID={company}");
    Ok(())
}
