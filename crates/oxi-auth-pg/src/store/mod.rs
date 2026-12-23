//! PostgreSQL store, one file per room.

use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;

pub use crate::courier::BackgroundConfig;
use crate::db::{AuthDb, map_pg_err};

mod access_keys;
mod agents;
pub(crate) mod attempts;
mod audit;
mod consents;
mod contacts;
mod credentials;
mod delegations;
mod erasure;
mod external;
mod factors;
mod hold;
mod import;
mod invitations;
mod keys;
mod letters;
pub(crate) mod memberships;
pub(crate) mod merges;
mod older_sessions;
mod one_time;
mod outbox;
mod people;
mod places;
mod recovery;
pub(crate) mod roles;
mod screen_pins;
mod services;
mod sessions;
mod trusted_places;

pub use access_keys::{issue_access_key, replace_access_key, revoke_access_key};
pub use agents::{add_agent, disable_agent, enable_agent};
pub use audit::{AuditRotation, record_audit_entry};
#[cfg(test)]
pub(crate) use audit::{bind_page, page_sql};
pub use consents::{accept_consent, claim_early_consents, unlink_consents, withdraw_consent};
pub use contacts::{
    ContactKeyReport, add_contact, cancel_contact_removal, confirm_contact, make_primary,
    remove_contact,
};
pub use credentials::set_password;
pub use delegations::{accept_result, delegate, may_work, revoke_delegation};
pub use erasure::{
    ErasureTickReport, ErasureWorkerConfig, MergeLedgerHook, NoMerges, ReplayMergeHook,
    STEP_CONSENTS, STEP_CREDENTIALS, STEP_PROFILE, acknowledge_erasure, apply_closing,
    apply_journal_page_for_recovery, begin_recovery, bring_erasure_forward,
    check_journal_for_readiness, claim_ready_step, clear_recovery_stop,
    close_all_access_for_recovery, confirm_erasure_holds, drive_erasure_steps, erase_now,
    find_erasure, find_open_erasure_of, finish_recovery, give_back_erasure,
    import_waiting_erasures, joined_people, lift_erasure_hold, list_active_erasures,
    module_erasure_steps, module_erasure_steps_with_clock, module_table_treatments,
    personal_tables, place_erasure_hold, process_erasure_tick, read_readiness_state,
    record_step_answer, register_erasure_steps, replace_signing_keys_for_recovery,
    report_stalled_sending, request_erasure, reset_stopped_recovery, restart_waiting_for_recovery,
    retire_erasure_step, run_recovery, seal_erasure, send_and_acknowledge, verify_erasure_coverage,
};
pub use external::{
    cancel_external_unlink, cancel_external_unlink_by_id, link_external, list_external,
    sign_in_externally, unlink_external, unlink_external_by_id,
};
pub use factors::{
    DEFAULT_REWRAP_BATCH_SIZE, MAX_REWRAP_BATCH_SIZE, RewrapReport, add_passkey,
    confirm_pending_totp, remove_passkey, remove_totp, stage_pending_totp,
    update_passkey_after_auth,
};
pub use hold::{hold_people_here, hold_person_here};
#[cfg(test)]
pub(crate) use import::{LOCK_PEOPLE_SQL, give_roles_for_test};
pub use import::{import_people, import_people_batch, rollback_import_batch};
pub use invitations::{
    accept_invitation, check_invitation, invite, invite_by_actor, register_with_invitation,
    renew_invitation, revoke_invitation,
};
pub use letters::finish_leaving_entrances;
#[cfg(test)]
pub(crate) use letters::{TAKE_LETTERS, finish_leaving_for_person};
pub(crate) use memberships::member_of;
pub use memberships::{add_member, end_member, resume_member, sign_out_here, suspend_member};
pub use merges::{merge, separate};
pub use older_sessions::{
    check_bridge_session, clean_exchanged_sessions, close_bridge_session, exchange_older_session,
    open_bridge_session, renew_bridge_session,
};
pub use one_time::{redeem_address_proof, start_address_validation, verify_address_validation};
pub(crate) use one_time::{spend_code_in_conn, try_code_in_conn};
pub(crate) use people::hold_person;
pub use people::{
    block_person, create_member, create_person, create_person_with_id, rename, set_locale,
    sign_out_everywhere, unblock_person,
};
pub use places::{create_organization, move_place, put_places, resume_place, suspend_place};
pub use recovery::{
    ask_for_confirmation, confirm_recovery, recent_additions, record_second_factor_reopened,
    renew_password, renew_password_and_clean_recent, replace_contact, reset_password,
};
pub use roles::{
    GivenOwnership, assign_role, create_role, edit_role, end_member_by, give_ownership_by_server,
    invite_by, lift_personal, move_place_by, require, require_operator, resume_member_by,
    resume_place_by, retire_role, revoke_assignment, rights_of, rights_of_membership,
    rights_of_service, set_personal, suspend_member_by, suspend_place_by,
};
pub use services::{add_service, switch_service};
pub use sessions::{open_session, revoke_own_session, revoke_session, revoke_sessions_of};
#[cfg(test)]
pub(crate) use trusted_places::idle_sweep_sleep_after;
pub use trusted_places::{
    add_network, list_active_computers, register_computer, revoke_computer,
    revoke_idle_trusted_computers, revoke_network, set_member_only_from_trusted,
};

/// Implements the store ports of `oxi-auth-core` over one [`AuthDb`].
#[derive(Debug, Clone)]
pub struct PgAuthStore {
    db: AuthDb,
    background: BackgroundConfig,
}

impl PgAuthStore {
    #[must_use]
    pub const fn new(db: AuthDb) -> Self {
        Self {
            db,
            background: BackgroundConfig::const_default(),
        }
    }

    /// Replace the [`BackgroundConfig`] used by [`Self::run_in_background`] and
    /// [`Self::run_in_background_with_erasure`].
    #[must_use]
    pub fn with_background_config(mut self, background: BackgroundConfig) -> Self {
        self.background = background;
        self
    }

    /// Automatically revoke active trusted computers after `days` days without a sign-in or
    /// refresh (`1..=3650`) when running background tasks.
    pub fn with_trusted_computer_idle_days(mut self, days: u32) -> AuthResult<Self> {
        self.background = self.background.with_trusted_computer_idle_days(days)?;
        Ok(self)
    }

    /// Current background maintenance configuration of this store.
    #[must_use]
    pub const fn background_config(&self) -> &BackgroundConfig {
        &self.background
    }

    /// Transactions of this store, also inside a transaction of the project.
    #[must_use]
    pub const fn db(&self) -> &AuthDb {
        &self.db
    }

    /// Close the connection pools.
    pub async fn close(&self) {
        self.db.close().await;
    }

    /// Repeat the startup check: connectivity, roles, migrations, rights, and row rules.
    pub async fn verify_readiness(&self) -> AuthResult<()> {
        self.db.verify().await
    }
}

/// A version or an epoch: it starts at one and only grows.
pub(crate) fn counter(row: &PgRow, column: &str) -> AuthResult<u64> {
    let value: i64 = row.try_get(column).map_err(map_pg_err)?;
    u64::try_from(value).map_err(|_| AuthError::Serialization(format!("negative {column}")))
}
