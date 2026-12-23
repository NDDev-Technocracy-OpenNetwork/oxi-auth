//! Ports for second factors: staged and active TOTP, recovery codes, passkeys.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::external::PersonHere;
use crate::factors::PasskeyRecord;
use crate::letters::Occasion;
use crate::secret::{SealedEnvelope, SealingKeyRing};
use crate::sign_in::Ways;
use crate::totp::{ActiveTotpCredential, PendingTotpEnrollment, TotpSecret};

/// Count of stored TOTP secrets grouped by sealing `key_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecretCounts {
    /// Rows in `totp_active`, grouped by `encrypted_seed.key_id`.
    pub active: BTreeMap<String, u64>,
    /// Unexpired rows in `totp_pending`, grouped by `encrypted_seed.key_id`.
    pub pending: BTreeMap<String, u64>,
    /// Expired rows still present in `totp_pending`, grouped by `encrypted_seed.key_id`.
    #[serde(default)]
    pub expired_pending: BTreeMap<String, u64>,
}

impl SealedSecretCounts {
    /// Combined active + unexpired pending secret counts per `key_id` (rows that require the
    /// sealing key to be rewrapped rather than simply purged).
    #[must_use]
    pub fn live_by_key(&self) -> BTreeMap<String, u64> {
        let mut total = self.active.clone();
        for (key_id, count) in &self.pending {
            *total.entry(key_id.clone()).or_insert(0) += *count;
        }
        total
    }

    /// Combined active + unexpired pending + expired pending secret counts per `key_id`.
    #[must_use]
    pub fn by_key(&self) -> BTreeMap<String, u64> {
        let mut total = self.live_by_key();
        for (key_id, count) in &self.expired_pending {
            *total.entry(key_id.clone()).or_insert(0) += *count;
        }
        total
    }

    /// Counts of secrets sealed with any key other than `active_key_id`.
    #[must_use]
    pub fn outside_by_key(&self, active_key_id: &str) -> BTreeMap<String, u64> {
        self.by_key()
            .into_iter()
            .filter(|(key_id, count)| *count > 0 && key_id != active_key_id)
            .collect()
    }

    /// Total number of secrets sealed with any key other than `active_key_id`.
    #[must_use]
    pub fn outside(&self, active_key_id: &str) -> u64 {
        self.outside_by_key(active_key_id).values().copied().sum()
    }
}

/// Source table and liveness class of a [`SealedSecretSample`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealedSecretKind {
    #[serde(rename = "totp_active")]
    Active,
    #[serde(rename = "totp_pending")]
    Pending,
    #[serde(rename = "totp_pending_expired")]
    ExpiredPending,
}

impl SealedSecretKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "totp_active",
            Self::Pending => "totp_pending",
            Self::ExpiredPending => "totp_pending_expired",
        }
    }
}

/// One stored TOTP secret sampled per `(kind, key_id)` to verify that a [`SealingKeyRing`] holds
/// matching decryption bytes, not only matching `key_id` strings.
///
/// `Debug` omits `person_id` and ciphertext bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecretSample {
    pub kind: SealedSecretKind,
    pub person_id: Uuid,
    pub credential_version: u64,
    pub encrypted_seed: SealedEnvelope,
}

impl fmt::Debug for SealedSecretSample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecretSample")
            .field("kind", &self.kind)
            .field("key_id", &self.encrypted_seed.key_id)
            .field("version", &self.encrypted_seed.version)
            .finish_non_exhaustive()
    }
}

/// Verify that `ring` decrypts every sampled stored TOTP secret with its exact
/// `(deployment_realm, person_id, credential_version)` HKDF scope and AEAD AAD. Returns each
/// `key_id` that failed decryption mapped to the first failing row kind.
#[must_use]
pub fn verify_sealed_totp_samples(
    ring: &SealingKeyRing,
    deployment_realm: &str,
    samples: &[SealedSecretSample],
    now: DateTime<Utc>,
) -> BTreeMap<String, SealedSecretKind> {
    let mut unreadable = BTreeMap::new();
    for sample in samples {
        let key_id = &sample.encrypted_seed.key_id;
        if unreadable.contains_key(key_id) {
            continue;
        }
        if TotpSecret::open_from_rest(
            ring,
            &sample.encrypted_seed,
            deployment_realm,
            sample.person_id,
            sample.credential_version,
            now,
        )
        .is_err()
        {
            unreadable.insert(key_id.clone(), sample.kind);
        }
    }
    unreadable
}

/// Human-readable refusal naming every sealing key that failed sample decryption against stored
/// TOTP secrets. Contains zero PII and zero secret material.
#[must_use]
pub fn format_unreadable_sealing_keys(unreadable: &BTreeMap<String, SealedSecretKind>) -> String {
    if unreadable.len() == 1
        && let Some((key_id, kind)) = unreadable.iter().next()
    {
        return format!(
            "sealing key '{key_id}' failed decryption self-test on stored {} secret; \
             verify key_hex and deployment_realm match what sealed the database",
            kind.as_str()
        );
    }
    let list = unreadable
        .iter()
        .map(|(key_id, kind)| format!("'{key_id}' ({})", kind.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "sealing keys failed decryption self-test on stored secrets: {list}; \
         verify key_hex and deployment_realm match what sealed the database"
    )
}

/// Parameters for atomically updating a matched active passkey credential after WebAuthn authentication.
#[derive(Debug, Clone)]
pub struct UpdatePasskeyAuthSpec {
    pub person_id: Uuid,
    pub rp_id: String,
    pub credential_id: String,
    pub expected_prev_sign_count: u32,
    pub new_sign_count: u32,
    pub new_backup_state: bool,
    pub updated_credential_json: serde_json::Value,
    pub now: DateTime<Utc>,
}

/// Second factors belong to a person and are the same at every organization. Only whether one is
/// required is said by the membership.
#[dynosaur::dynosaur(pub DynFactorStore = dyn(box) FactorStore)]
pub trait FactorStore: Send + Sync {
    /// Everything the person can sign in or confirm with, and what this membership asks of them.
    /// `None` for somebody who never took part in the organization.
    fn ways_of(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<Ways>>> + Send;

    /// It takes the place of an enrollment the person has started before.
    fn stage_pending_totp(
        &self,
        pending: PendingTotpEnrollment,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn get_pending_totp(
        &self,
        person_id: Uuid,
        enrollment_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<PendingTotpEnrollment>>> + Send;

    /// Atomically confirm pending TOTP enrollment, swapping active credential & recovery codes
    /// and deleting the pending row in one transaction. Returns the newly activated credential.
    fn confirm_pending_totp(
        &self,
        person_id: Uuid,
        enrollment_id: Uuid,
        initial_accepted_step: u64,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<ActiveTotpCredential>> + Send;

    fn get_active_totp(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<ActiveTotpCredential>>> + Send;

    /// Atomically record a strictly increasing accepted TOTP step of this version.
    fn record_totp_step_durable(
        &self,
        person_id: Uuid,
        credential_version: u64,
        step: u64,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Atomically burn a single recovery code hash from the active TOTP credential.
    fn burn_recovery_code(
        &self,
        person_id: Uuid,
        burned_hash: &str,
    ) -> impl Future<Output = AuthResult<usize>> + Send;

    fn list_passkeys(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<PasskeyRecord>>> + Send;

    fn add_passkey(
        &self,
        record: PasskeyRecord,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Conditionally update the exact active passkey row (counter + BE/BS flags + last_used_at).
    /// Fails closed if the credential was removed/revoked or counter regressed during ceremony!
    fn update_passkey_after_auth(
        &self,
        spec: UpdatePasskeyAuthSpec,
    ) -> impl Future<Output = AuthResult<PasskeyRecord>> + Send;

    /// Count stored TOTP secrets (`totp_active`, unexpired `totp_pending`, and expired
    /// `totp_pending`) grouped by sealing `key_id`. Used before removing a sealing key to verify
    /// no secrets still rely on it.
    fn sealed_secret_counts(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<SealedSecretCounts>> + Send;

    /// Sample at most one stored TOTP secret per `(kind, key_id)` across `totp_active` and
    /// `totp_pending` (live and expired) so callers can verify key material by decrypting a real
    /// stored envelope.
    fn sealed_secret_samples(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<SealedSecretSample>>> + Send;

    /// Remove the active TOTP credential (and any pending replacement) of a person, record
    /// `TotpRemoved` in the audit log of every active organization in the same transaction, and
    /// warn them by letter. Returns [`NotFound`](crate::AuthError::NotFound) when no active TOTP
    /// is set.
    fn remove_totp(
        &self,
        who: PersonHere,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Revoke one active passkey of a person, record `PasskeyRemoved` in the audit log of every
    /// active organization in the same transaction, and warn them by letter. Returns
    /// [`NotFound`](crate::AuthError::NotFound) when no matching active passkey exists.
    fn remove_passkey(
        &self,
        who: PersonHere,
        passkey_id: Uuid,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}
