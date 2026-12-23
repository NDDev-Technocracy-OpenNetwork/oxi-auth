//! Everything that works once: codes by email or phone, unfinished steps of a sign-in, and values
//! that must not be repeated.
//!
//! An id is the only key to its record and only the client that started the step has it. The store
//! gets a hash of the id, so a copy of the store opens nothing.

use std::fmt;

use chrono::{DateTime, TimeDelta, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::contact::{Contact, ContactKind};
use crate::error::{AuthError, AuthResult};
use crate::factors::{EmailOtpPurpose, StoredPasskeyChallenge, hash_email_otp};
use crate::merge::Fingerprint;
use crate::oauth::{OAuthFlowIntent, OAuthStateRecord};
use crate::people::ProvedContact;
use crate::ports::OneTimeStore;
use crate::recovery::ContactReplacement;
use crate::secret::{ZeroizedString, ct_eq_str, domain_hash_hex, prefixed_random_zeroized};
use crate::totp::{MfaChallengeRecord, MfaEnrollmentSessionRecord};

/// Attempts of one issued code.
pub const CODE_ATTEMPTS: u16 = 5;

const ID_HASH_CONTEXT: &str = "oxi-auth.one-time-id.v1";

/// Hash of the id of a record, the only form the store sees.
pub(crate) fn record_hash<T: OneTimeRecord>(id: &str) -> String {
    hash_id(T::KIND, id)
}

pub(crate) fn hash_id(kind: &str, id: &str) -> String {
    let mut material = format!("{kind}:{id}");
    let digest = domain_hash_hex(ID_HASH_CONTEXT, material.as_bytes());
    material.zeroize();
    digest
}

/// A record as the store keeps it.
#[derive(Clone)]
pub struct OneTimeValue {
    pub kind: &'static str,
    pub id_hash: String,
    pub tenant_id: Uuid,
    /// Erasing the person removes the record.
    pub person_id: Option<Uuid>,
    /// The record without its id.
    pub payload: serde_json::Value,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OneTimeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeValue")
            .field("kind", &self.kind)
            .field("tenant_id", &self.tenant_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// State of an unfinished step, read back once.
pub trait OneTimeRecord: Serialize + DeserializeOwned + Send {
    const KIND: &'static str;

    fn id_mut(&mut self) -> &mut String;
    fn tenant_id(&self) -> Uuid;
    fn person_id(&self) -> Option<Uuid>;
    fn expires_at(&self) -> DateTime<Utc>;
}

macro_rules! one_time_record {
    ($record:ty, $kind:literal, $id:ident, |$this:ident| $person_id:expr) => {
        impl $crate::one_time::OneTimeRecord for $record {
            const KIND: &'static str = $kind;

            fn id_mut(&mut self) -> &mut String {
                &mut self.$id
            }
            fn tenant_id(&self) -> Uuid {
                self.tenant_id
            }
            fn person_id(&self) -> Option<Uuid> {
                let $this = self;
                $person_id
            }
            fn expires_at(&self) -> DateTime<Utc> {
                self.expires_at
            }
        }
    };
}

pub(crate) use one_time_record;

one_time_record!(
    MfaChallengeRecord,
    "mfa_challenge",
    challenge_id,
    |record| Some(record.person_id)
);
one_time_record!(
    MfaEnrollmentSessionRecord,
    "mfa_enrollment",
    enrollment_sid,
    |record| Some(record.person_id)
);
one_time_record!(
    StoredPasskeyChallenge,
    "passkey_challenge",
    challenge_id,
    |record| record.person_id
);
one_time_record!(OAuthStateRecord, "oauth_state", state, |record| {
    match &record.intent {
        OAuthFlowIntent::Login => None,
        OAuthFlowIntent::LinkAccount { person_id, .. } => Some(*person_id),
    }
});

/// Serialize a typed one-time record into its stored [`OneTimeValue`], hashing and zeroizing its ID.
pub fn into_value<T: OneTimeRecord>(mut record: T) -> AuthResult<OneTimeValue> {
    let mut id = std::mem::take(record.id_mut());
    let id_hash = hash_id(T::KIND, &id);
    id.zeroize();
    Ok(OneTimeValue {
        kind: T::KIND,
        id_hash,
        tenant_id: record.tenant_id(),
        person_id: record.person_id(),
        payload: serde_json::to_value(&record)
            .map_err(|e| AuthError::Serialization(e.to_string()))?,
        expires_at: record.expires_at(),
    })
}

/// Keep the record until it is taken or expires.
pub async fn put<S, T>(store: &S, record: T, now: DateTime<Utc>) -> AuthResult<()>
where
    S: OneTimeStore + ?Sized,
    T: OneTimeRecord,
{
    let value = into_value(record)?;
    store.put_value(value, now).await
}

/// Keep the record, or replace an existing one of the same kind, id, and organization.
pub async fn upsert<S, T>(store: &S, record: T, now: DateTime<Utc>) -> AuthResult<()>
where
    S: OneTimeStore + ?Sized,
    T: OneTimeRecord,
{
    let value = into_value(record)?;
    store.upsert_value(value, now).await
}

/// Look at the record and leave it in place.
pub async fn read<S, T>(store: &S, id: &str, now: DateTime<Utc>) -> AuthResult<Option<T>>
where
    S: OneTimeStore + ?Sized,
    T: OneTimeRecord,
{
    let payload = store
        .read_value(T::KIND, &hash_id(T::KIND, id), now)
        .await?;
    payload.map(|payload| decode(payload, id)).transpose()
}

/// Get the record and use it up. Of any number of callers at once exactly one gets it.
pub async fn take<S, T>(store: &S, id: &str, now: DateTime<Utc>) -> AuthResult<Option<T>>
where
    S: OneTimeStore + ?Sized,
    T: OneTimeRecord,
{
    let payload = store
        .take_value(T::KIND, &hash_id(T::KIND, id), now)
        .await?;
    payload.map(|payload| decode(payload, id)).transpose()
}

fn decode<T: OneTimeRecord>(payload: serde_json::Value, id: &str) -> AuthResult<T> {
    let mut record: T =
        serde_json::from_value(payload).map_err(|e| AuthError::Serialization(e.to_string()))?;
    id.clone_into(record.id_mut());
    Ok(record)
}

/// How long a new person has to finish signing up after proving the address.
pub const ADDRESS_PROOF_TTL: TimeDelta = TimeDelta::minutes(10);

/// Somebody has proved an address nobody has yet, and may be created with it at one organization.
///
/// The browser gets the token and hands it to the server of the project, which exchanges it for a
/// [`ProvedContact`] and creates the person in one transaction. This is the only record that is
/// used up in a transaction of the project: a rollback brings it back, but then there is no person
/// either. A code or an attempt must never come back like this.
#[derive(Clone, Serialize, Deserialize)]
pub struct AddressProof {
    token: ZeroizedString,
    tenant_id: Uuid,
    address: ClaimedAddress,
    proved_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

one_time_record!(AddressProof, "address_proof", token, |_record| None);

impl std::fmt::Debug for AddressProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressProof([REDACTED])")
    }
}

impl AddressProof {
    /// For the room that has just checked a code sent to this address.
    #[must_use]
    pub fn new(tenant_id: Uuid, contact: &Contact, now: DateTime<Utc>) -> Self {
        Self {
            token: prefixed_random_zeroized("addr_", 32),
            tenant_id,
            address: contact.into(),
            proved_at: now,
            expires_at: now
                .checked_add_signed(ADDRESS_PROOF_TTL)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        }
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    #[must_use]
    pub const fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Key of the stored record.
    #[must_use]
    pub fn id_hash(token: &str) -> String {
        hash_id(Self::KIND, token)
    }

    /// Exchange what the store has given up for this token.
    pub fn redeem(payload: serde_json::Value) -> AuthResult<ProvedContact> {
        let proof: Self =
            serde_json::from_value(payload).map_err(|e| AuthError::Serialization(e.to_string()))?;
        Ok(ProvedContact::new(
            proof.address.try_into()?,
            proof.proved_at,
        ))
    }
}

/// The address a proof was issued for, without using the proof up.
///
/// A new password is checked and hashed before the transaction that creates the person, because
/// that takes long, and the check has to know the address: `PasswordEnrollmentContext` refuses a
/// password made of it. The answer is no [`ProvedContact`], so nobody can be created with it.
pub async fn read_address_proof<S: OneTimeStore + ?Sized>(
    store: &S,
    tenant_id: Uuid,
    token: &str,
    now: DateTime<Utc>,
) -> AuthResult<Contact> {
    read::<_, AddressProof>(store, token, now)
        .await?
        .filter(|proof| proof.tenant_id == tenant_id)
        .ok_or(AuthError::AddressNotProved)?
        .address
        .try_into()
}

/// How a code reaches the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeChannel {
    Email,
    Phone,
}

impl CodeChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
        }
    }
}

/// Purpose of a stored one-time code.
///
/// Kept separate from [`EmailOtpPurpose`] so that internal purposes (such as
/// [`Self::MergeConfirmation`]) are never accepted by `/v1/auth/email-otp/*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodePurpose {
    AddressValidation,
    AccountRecovery,
    SignIn,
    SecondStep,
    DeviceConfirmation,
    /// Holder of a record confirming a merge plan bound to its fingerprint.
    MergeConfirmation,
}

impl CodePurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddressValidation => "address_validation",
            Self::AccountRecovery => "account_recovery",
            Self::SignIn => "sign_in",
            Self::SecondStep => "second_step",
            Self::DeviceConfirmation => "device_confirmation",
            Self::MergeConfirmation => "merge_confirmation",
        }
    }
}

impl From<EmailOtpPurpose> for CodePurpose {
    fn from(purpose: EmailOtpPurpose) -> Self {
        match purpose {
            EmailOtpPurpose::AddressValidation => Self::AddressValidation,
            EmailOtpPurpose::AccountRecovery => Self::AccountRecovery,
            EmailOtpPurpose::SignIn => Self::SignIn,
            EmailOtpPurpose::SecondStep => Self::SecondStep,
            EmailOtpPurpose::DeviceConfirmation => Self::DeviceConfirmation,
        }
    }
}

/// What a right code proves.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeClaim {
    /// The issuing sign-in and its delivery scope. The two digests contain no raw identifiers.
    EmailSecondStep {
        sign_in_hash: String,
        place: Uuid,
        source_hash: String,
        known_device: bool,
    },
    /// The signed-in person owns this contact of theirs.
    Contact(Uuid),
    /// Somebody who is about to sign up owns this address.
    Address(ClaimedAddress),
    /// The person has this new address, and somebody has made sure that it is the person.
    Replacement(ContactReplacement),
    /// The recovery code was sent to this verified contact of the person. Checked again on verify
    /// and on password reset.
    RecoveryContact(Uuid),
    /// The person has named themselves in a way of the project, for example `ticket`. The code
    /// works as any other, and the session remembers how it began.
    OwnWay(String),
    /// Holder of `record` confirms the merge plan with fingerprint `plan`.
    MergeConfirmation { record: Uuid, plan: Fingerprint },
}

/// Non-secret ownership metadata of a live one-time code, read without consuming an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeOwner {
    pub tenant_id: Uuid,
    pub person_id: Option<Uuid>,
    pub claim: Option<CodeClaim>,
}

/// An address as it was typed, with the form it is looked up by. `Debug` hides both.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedAddress {
    kind: ContactKind,
    entered: String,
    key: String,
}

impl From<&Contact> for ClaimedAddress {
    fn from(contact: &Contact) -> Self {
        Self {
            kind: contact.kind(),
            entered: contact.entered().to_owned(),
            key: contact.key().to_owned(),
        }
    }
}

impl TryFrom<ClaimedAddress> for Contact {
    type Error = AuthError;

    fn try_from(address: ClaimedAddress) -> AuthResult<Self> {
        Self::from_stored(address.kind, address.entered, address.key)
            .map_err(|e| AuthError::Serialization(e.to_string()))
    }
}

impl std::fmt::Debug for ClaimedAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClaimedAddress([REDACTED])")
    }
}

/// An issued code. It is bound to its purpose, its channel, and the client that has its id.
#[derive(Clone, PartialEq, Eq)]
pub struct OneTimeCode {
    pub id_hash: String,
    pub tenant_id: Uuid,
    /// Person the address belongs to, if there is one.
    pub person_id: Option<Uuid>,
    pub channel: CodeChannel,
    pub purpose: CodePurpose,
    /// `None` when a right code only answers its purpose.
    pub claim: Option<CodeClaim>,
    /// Hash of the address the code was sent to.
    pub target_hash: String,
    /// Keyed digest of the code, see [`hash_email_otp`].
    pub code_hash: String,
    pub attempts_left: u16,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OneTimeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeCode")
            .field("tenant_id", &self.tenant_id)
            .field("channel", &self.channel)
            .field("purpose", &self.purpose)
            .field("attempts_left", &self.attempts_left)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Hash of the id of a code, the only form the store sees.
pub fn hash_code_id(id: &str) -> String {
    hash_id("code", id)
}

/// Candidate submitted by a client to verify a one-time code.
pub struct CodeCandidate<'a> {
    pub id: &'a str,
    pub channel: CodeChannel,
    pub purpose: CodePurpose,
    pub code: &'a str,
    pub mac_secret: &'a [u8],
    pub now: DateTime<Utc>,
}

/// Check a code and use it up when it is right.
///
/// The attempt is spent before the comparison: checks sent at once cannot get more of them than the
/// code has. Every refusal looks the same.
pub async fn check_code<S: OneTimeStore + ?Sized>(
    store: &S,
    id: &str,
    channel: CodeChannel,
    purpose: CodePurpose,
    candidate: &str,
    mac_secret: &[u8],
    now: DateTime<Utc>,
) -> AuthResult<OneTimeCode> {
    check_code_with(
        store,
        CodeCandidate {
            id,
            channel,
            purpose,
            code: candidate,
            mac_secret,
            now,
        },
        |_| Ok(()),
    )
    .await
}

/// Check a code and use it up only when it matches and `accept` admits the stored record.
///
/// `accept` runs after verifying the code digest and before spending the row, so a refusal (wrong
/// member, wrong site, turned-off way) neither creates a pre-verification oracle nor consumes
/// another caller's code.
pub async fn check_code_with<S, F>(
    store: &S,
    candidate: CodeCandidate<'_>,
    accept: F,
) -> AuthResult<OneTimeCode>
where
    S: OneTimeStore + ?Sized,
    F: FnOnce(&OneTimeCode) -> AuthResult<()>,
{
    let id_hash = hash_code_id(candidate.id);
    let code = store
        .try_code(
            &id_hash,
            candidate.channel,
            candidate.purpose,
            candidate.now,
        )
        .await?
        .ok_or(AuthError::InvalidEmailOtp)?;
    let expected = hash_email_otp(
        code.tenant_id,
        &code.target_hash,
        code.purpose,
        candidate.code,
        candidate.mac_secret,
    );
    if !ct_eq_str(&expected, &code.code_hash) {
        return Err(AuthError::InvalidEmailOtp);
    }
    accept(&code)?;
    if store.spend_code(&id_hash).await? {
        Ok(code)
    } else {
        Err(AuthError::InvalidEmailOtp)
    }
}

/// Values that may be presented once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayGuard {
    TelegramAssertion,
    /// Proof of a web server of the project, see `x-oxi-bff-proof`.
    SenderProof,
}

impl ReplayGuard {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TelegramAssertion => "telegram_assertion",
            Self::SenderProof => "sender_proof",
        }
    }
}
