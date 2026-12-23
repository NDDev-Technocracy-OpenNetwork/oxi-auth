//! Ports for external providers: hashing, breach checks, OAuth, WebAuthn.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::factors::PasskeyRecord;
use crate::oauth::{OAuthProviderConfig, VerifiedExternalIdentity};
use crate::password::{AdmittedPassword, PasswordCheck};
use crate::screen_pin::AdmittedPin;
use crate::secret::SecretString;

/// Pure-Rust RPITIT hexagonal port for concurrency-bounded async password hashing.
#[dynosaur::dynosaur(pub DynAsyncPasswordHasher = dyn(box) AsyncPasswordHasher)]
pub trait AsyncPasswordHasher: Send + Sync {
    /// Hash a new password. It takes only a password that passed `PasswordGate::admit`.
    fn hash_new_password(
        &self,
        password: AdmittedPassword,
    ) -> impl Future<Output = AuthResult<String>> + Send;

    /// Hash the PIN of a screen. It takes only one that passed
    /// [`ScreenPins::set`](crate::screen_pin::ScreenPins::set).
    fn hash_screen_pin(&self, pin: AdmittedPin) -> impl Future<Output = AuthResult<String>> + Send;

    fn verify_password(
        &self,
        password: SecretString,
        phc_hash: String,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Check a password typed at sign-in. `None` stands for an unknown login and for a person
    /// without a password. The time of the answer does not tell which hash is stored, if any.
    fn check_sign_in(
        &self,
        password: SecretString,
        stored_hash: Option<String>,
    ) -> impl Future<Output = AuthResult<PasswordCheck>> + Send;
}

/// Answer of a completed lookup in a list of breached passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreachLookup {
    Listed,
    NotListed,
}

/// Which list a [`BreachChecker`] answers from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreachListKind {
    Production,
    /// A tiny list for development and tests. It protects nobody.
    Test,
}

/// Pure-Rust RPITIT hexagonal port for looking up breached passwords.
///
/// A lookup that could not run is an error, never [`BreachLookup::NotListed`].
#[dynosaur::dynosaur(pub DynBreachChecker = dyn(box) BreachChecker)]
pub trait BreachChecker: Send + Sync {
    /// `password` is in the NFC form, exactly as it is going to be hashed.
    fn lookup(
        &self,
        password: &SecretString,
    ) -> impl Future<Output = AuthResult<BreachLookup>> + Send;

    fn list_kind(&self) -> BreachListKind;
}

/// Pure-Rust RPITIT hexagonal port for external OAuth 2.1 / OIDC identity provider exchanges.
#[dynosaur::dynosaur(pub DynOAuthIdpClient = dyn(box) OAuthIdpClient)]
pub trait OAuthIdpClient: Send + Sync {
    fn exchange_and_verify(
        &self,
        provider: &OAuthProviderConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&SecretString>,
        expected_nonce: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<VerifiedExternalIdentity>> + Send;
}

/// Verified WebAuthn registration result returned by [`PasskeyCeremonyProvider`].
#[derive(Debug, Clone)]
pub struct CompletedPasskeyRegistration {
    pub credential_id: String,
    pub credential_json: serde_json::Value,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// Verified WebAuthn authentication result returned by [`PasskeyCeremonyProvider`].
#[derive(Debug, Clone)]
pub struct CompletedPasskeyAuthentication {
    pub credential_id: String,
    pub prev_sign_count: u32,
    pub new_sign_count: u32,
    pub new_backup_state: bool,
    pub updated_credential_json: serde_json::Value,
}

/// Pure-Rust RPITIT hexagonal port for WebAuthn Level 3 ceremonies (`webauthn-rs` in `oxi-auth-providers`).
#[dynosaur::dynosaur(pub DynPasskeyCeremonyProvider = dyn(box) PasskeyCeremonyProvider)]
pub trait PasskeyCeremonyProvider: Send + Sync {
    fn rp_id(&self) -> &str;

    fn start_registration(
        &self,
        person_id: Uuid,
        username: &str,
        display_name: &str,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<(serde_json::Value, serde_json::Value)>;

    fn finish_registration(
        &self,
        credential_payload: serde_json::Value,
        stored_state_json: serde_json::Value,
    ) -> AuthResult<CompletedPasskeyRegistration>;

    fn start_authentication(
        &self,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<(serde_json::Value, serde_json::Value)>;

    /// Generate uniform anti-enumeration WebAuthn options (without `allowCredentials`) for
    /// unknown, inactive, or passkey-less accounts.
    fn start_decoy_authentication(&self) -> AuthResult<serde_json::Value>;

    fn finish_authentication(
        &self,
        credential_payload: serde_json::Value,
        stored_state_json: serde_json::Value,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<CompletedPasskeyAuthentication>;
}
