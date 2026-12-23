//! Fault injection over the real PostgreSQL store.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use oxi_auth_core::external::PersonHere;
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::ports::{
    FactorStore, SealedSecretCounts, SealedSecretSample, UpdatePasskeyAuthSpec,
};
use oxi_auth_core::sign_in::Ways;
use oxi_auth_core::totp::{ActiveTotpCredential, PendingTotpEnrollment};
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_pg::PgAuthStore;
use uuid::Uuid;

/// Delegates every factor operation to the real `PgAuthStore` and injects `StoreUnavailable`
/// into `record_totp_step_durable` while the flag is set.
#[derive(Clone)]
pub struct FactorStoreFaultProxy {
    pub inner: PgAuthStore,
    pub fail_record_totp_step: Arc<AtomicBool>,
}

impl FactorStore for FactorStoreFaultProxy {
    async fn ways_of(&self, tenant_id: Uuid, person_id: Uuid) -> AuthResult<Option<Ways>> {
        self.inner.ways_of(tenant_id, person_id).await
    }

    async fn stage_pending_totp(&self, pending: PendingTotpEnrollment) -> AuthResult<()> {
        self.inner.stage_pending_totp(pending).await
    }

    async fn get_pending_totp(
        &self,
        person_id: Uuid,
        enrollment_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<PendingTotpEnrollment>> {
        self.inner
            .get_pending_totp(person_id, enrollment_id, now)
            .await
    }

    async fn confirm_pending_totp(
        &self,
        person_id: Uuid,
        enrollment_id: Uuid,
        initial_accepted_step: u64,
        occasion: &Occasion,
    ) -> AuthResult<ActiveTotpCredential> {
        self.inner
            .confirm_pending_totp(person_id, enrollment_id, initial_accepted_step, occasion)
            .await
    }

    async fn get_active_totp(&self, person_id: Uuid) -> AuthResult<Option<ActiveTotpCredential>> {
        self.inner.get_active_totp(person_id).await
    }

    async fn record_totp_step_durable(
        &self,
        person_id: Uuid,
        credential_version: u64,
        step: u64,
    ) -> AuthResult<()> {
        if self.fail_record_totp_step.load(Ordering::SeqCst) {
            return Err(AuthError::StoreUnavailable(
                "injected transient postgres error".to_owned(),
            ));
        }
        self.inner
            .record_totp_step_durable(person_id, credential_version, step)
            .await
    }

    async fn burn_recovery_code(&self, person_id: Uuid, burned_hash: &str) -> AuthResult<usize> {
        self.inner.burn_recovery_code(person_id, burned_hash).await
    }

    async fn list_passkeys(&self, person_id: Uuid) -> AuthResult<Vec<PasskeyRecord>> {
        self.inner.list_passkeys(person_id).await
    }

    async fn add_passkey(&self, record: PasskeyRecord, occasion: &Occasion) -> AuthResult<()> {
        self.inner.add_passkey(record, occasion).await
    }

    async fn update_passkey_after_auth(
        &self,
        spec: UpdatePasskeyAuthSpec,
    ) -> AuthResult<PasskeyRecord> {
        self.inner.update_passkey_after_auth(spec).await
    }

    async fn sealed_secret_counts(&self, now: DateTime<Utc>) -> AuthResult<SealedSecretCounts> {
        self.inner.sealed_secret_counts(now).await
    }

    async fn sealed_secret_samples(
        &self,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<SealedSecretSample>> {
        self.inner.sealed_secret_samples(now).await
    }

    async fn remove_totp(&self, who: PersonHere, occasion: &Occasion) -> AuthResult<()> {
        self.inner.remove_totp(who, occasion).await
    }

    async fn remove_passkey(
        &self,
        who: PersonHere,
        passkey_id: Uuid,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        self.inner.remove_passkey(who, passkey_id, occasion).await
    }
}
