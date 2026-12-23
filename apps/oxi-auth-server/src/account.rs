//! Commands that help a person back into their account when nobody of their organization can.

use std::io::Read;
use std::path::PathBuf;

use chrono::Utc;
use clap::{ArgAction, Args, Subcommand};
use oxi_auth_core::audit::AuditActor;
use oxi_auth_core::contact::{Contact, DefaultCountry};
use oxi_auth_core::guessing::{GuessMethod, reopen_unknown_devices};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{EntranceUse, StoredContact};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, AttemptStore, ContactStore, RecoveryStore, TrustedPlaceStore,
};
use oxi_auth_core::recovery::{ContactReplacement, Helper};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::sign_in::Network;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::TokioPasswordHasher;
use uuid::Uuid;

#[derive(Subcommand, Debug)]
pub enum AccountCommand {
    /// Set a new password, for example of the last owner. It is checked like any new password.
    /// Every session ends, the second factor stays, and the person gets a letter.
    ResetPassword {
        /// Email or phone number the person signs in with.
        #[arg(long)]
        login: String,
        /// File with the new password. Without it the password is read from the standard input.
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Also remove contacts, external accounts, and second factors added within the last 7
        /// days (keeping the login contact), for responding to an account takeover.
        #[arg(long)]
        remove_recent: bool,
    },
    /// Put a new email or phone number in place of a lost one, for a person who takes part in
    /// several organizations, so that no employee may do it. Make sure who asks first: nothing
    /// proves the new address.
    ReplaceContact {
        /// The lost email or phone number. It stops signing in and gets a letter.
        #[arg(long)]
        lost: String,
        #[arg(long)]
        new: String,
    },
    /// Let a person in at an organization that waits for a confirmation of their new password.
    ConfirmRecovery {
        #[arg(long)]
        login: String,
        #[arg(long)]
        tenant_id: Uuid,
    },
    /// Whether somebody of the organization has to confirm every new password after a recovery.
    AskForConfirmation(AskForConfirmation),
    /// Lift the trusted-place restriction for a member who locked themselves out.
    AllowFromAnywhere {
        #[arg(long)]
        tenant_id: Uuid,
        #[arg(long)]
        login: String,
    },
    /// Add a trusted CIDR network for an organization when nobody can sign in to edit the list.
    AddTrustedNetwork {
        #[arg(long)]
        tenant_id: Uuid,
        #[arg(long)]
        cidr: Network,
        #[arg(long, default_value = "")]
        label: String,
    },
    /// Open unknown devices for the second factor again after too many wrong codes closed them.
    ReopenSecondFactor {
        /// Email or phone number the person signs in with.
        #[arg(long)]
        login: String,
    },
}

#[derive(Args, Debug)]
pub struct AskForConfirmation {
    #[arg(long)]
    tenant_id: Uuid,
    #[arg(long, action = ArgAction::Set)]
    asked: bool,
}

pub async fn run(
    store: &PgAuthStore,
    attempts: Option<&(impl AttemptStore + ?Sized)>,
    gate: impl FnOnce() -> Result<PasswordGate, String>,
    country: DefaultCountry,
    command: &AccountCommand,
) -> Result<(), String> {
    let now = Utc::now();
    let person_id = match command {
        AccountCommand::ResetPassword {
            login,
            password_file,
            remove_recent,
        } => {
            let owner = owner_of(store, login, country).await?;
            let password = read_password(password_file.as_ref())?;
            let ctx = PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: vec![login],
            };
            let admitted = gate()?
                .admit(&password, &ctx)
                .await
                .map_err(|e| format!("the new password is refused: {e}"))?;
            let hash = TokioPasswordHasher::default_owasp()
                .hash_new_password(admitted)
                .await
                .map_err(|e| format!("the new password was not hashed: {e}"))?;
            if *remove_recent {
                store
                    .renew_password_and_clean_recent(
                        owner.person_id,
                        owner.id,
                        SecretString::new(hash),
                        AuditActor::System,
                        &Occasion::at(now),
                    )
                    .await
                    .map_err(|e| format!("the password was not changed: {e}"))?;
            } else {
                store
                    .renew_password(
                        owner.person_id,
                        SecretString::new(hash),
                        AuditActor::System,
                        &Occasion::at(now),
                    )
                    .await
                    .map_err(|e| format!("the password was not changed: {e}"))?;
            }
            Some(owner.person_id)
        }
        AccountCommand::ReplaceContact { lost, new } => {
            let owner = owner_of(store, lost, country).await?;
            let new = Contact::parse(new, country).map_err(|e| format!("--new: {e}"))?;
            let helper = Helper::Above(AuditActor::System);
            let replacement = ContactReplacement::new(owner.person_id, owner.id, &new, helper);
            store
                .replace_contact(&replacement, &Occasion::at(now))
                .await
                .map_err(|e| format!("the contact was not replaced: {e}"))?;
            Some(owner.person_id)
        }
        AccountCommand::ConfirmRecovery { login, tenant_id } => {
            let owner = owner_of(store, login, country).await?;
            store
                .confirm_recovery(*tenant_id, owner.person_id, AuditActor::System, now)
                .await
                .map_err(|e| format!("not confirmed: {e}"))?;
            Some(owner.person_id)
        }
        AccountCommand::AskForConfirmation(setting) => {
            store
                .ask_for_confirmation(setting.tenant_id, setting.asked)
                .await
                .map_err(|e| format!("the setting was not changed: {e}"))?;
            None
        }
        AccountCommand::AllowFromAnywhere { tenant_id, login } => {
            let owner = owner_of(store, login, country).await?;
            store
                .set_member_only_from_trusted(*tenant_id, owner.person_id, false, now)
                .await
                .map_err(|e| format!("trusted-place restriction was not lifted: {e}"))?;
            Some(owner.person_id)
        }
        AccountCommand::AddTrustedNetwork {
            tenant_id,
            cidr,
            label,
        } => {
            store
                .add_network(*tenant_id, *cidr, label.clone(), None, now)
                .await
                .map_err(|e| format!("trusted network was not added: {e}"))?;
            None
        }
        AccountCommand::ReopenSecondFactor { login } => {
            let attempts = attempts
                .ok_or_else(|| "attempt store is required to reopen second factor".to_owned())?;
            let owner = owner_of(store, login, country).await?;
            reopen_unknown_devices(attempts, owner.person_id, GuessMethod::SecondFactor)
                .await
                .map_err(|e| format!("unknown devices were not reopened: {e}"))?;
            store
                .record_second_factor_reopened(owner.person_id, AuditActor::System, now)
                .await
                .map_err(|e| format!("reopening was not recorded in audit log: {e}"))?;
            Some(owner.person_id)
        }
    };
    println!(
        "{}",
        serde_json::json!({ "done": true, "person_id": person_id })
    );
    Ok(())
}

async fn owner_of(
    store: &PgAuthStore,
    login: &str,
    country: DefaultCountry,
) -> Result<StoredContact, String> {
    let contact = Contact::parse(login, country).map_err(|e| format!("the login: {e}"))?;
    store
        .find_by_contact(&contact)
        .await
        .map_err(|e| format!("people cannot be read: {e}"))?
        .filter(|stored| stored.used_for == EntranceUse::SignIn)
        .ok_or_else(|| "nobody signs in with this email or phone number".to_owned())
}

/// Never from the command line: other users of the machine see it there.
fn read_password(file: Option<&PathBuf>) -> Result<SecretString, String> {
    let text = match file {
        Some(path) => crate::read_secret_file_to_string(path, "--password-file")?,
        None => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("the standard input: {e}"))?;
            text
        }
    };
    Ok(SecretString::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}
