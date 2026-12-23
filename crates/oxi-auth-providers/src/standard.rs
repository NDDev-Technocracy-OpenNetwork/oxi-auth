use chrono::{DateTime, Utc};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::oauth::{OAuthProviderConfig, VerifiedExternalIdentity};
use oxi_auth_core::password::{AdmittedPassword, PasswordCheck};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, CompletedPasskeyAuthentication, CompletedPasskeyRegistration,
    OAuthIdpClient, PasskeyCeremonyProvider,
};
use oxi_auth_core::screen_pin::AdmittedPin;
use oxi_auth_core::{AuthResult, SecretString};
use serde_json::Value;
use uuid::Uuid;

use crate::{PasskeyConfig, PooledOAuthIdpClient, TokioPasswordHasher, WebAuthnPasskeyProvider};

/// Password hashing, external sign-in, and passkeys in one value: what the router needs from this
/// crate when a project has no wishes of its own.
#[derive(Debug, Clone)]
pub struct StandardProviders {
    hasher: TokioPasswordHasher,
    oauth: PooledOAuthIdpClient,
    passkeys: WebAuthnPasskeyProvider,
}

impl StandardProviders {
    /// Passkeys belong to the domain in `passkeys` for good: with another one they stop working.
    pub fn new(passkeys: &PasskeyConfig) -> AuthResult<Self> {
        Ok(Self {
            hasher: TokioPasswordHasher::default_owasp(),
            oauth: PooledOAuthIdpClient::new()?,
            passkeys: WebAuthnPasskeyProvider::new(passkeys)?,
        })
    }

    /// Hash passwords with other limits than [`TokioPasswordHasher::default_owasp`].
    #[must_use]
    pub fn with_hasher(mut self, hasher: TokioPasswordHasher) -> Self {
        self.hasher = hasher;
        self
    }

    /// Override the external OAuth/OIDC HTTP client (for example, to opt in to legacy TLS 1.2
    /// fallback via [`PooledOAuthIdpClient::with_tls`]).
    #[must_use]
    pub fn with_oauth_client(mut self, oauth: PooledOAuthIdpClient) -> Self {
        self.oauth = oauth;
        self
    }
}

impl AsyncPasswordHasher for StandardProviders {
    async fn hash_new_password(&self, password: AdmittedPassword) -> AuthResult<String> {
        self.hasher.hash_new_password(password).await
    }

    async fn hash_screen_pin(&self, pin: AdmittedPin) -> AuthResult<String> {
        self.hasher.hash_screen_pin(pin).await
    }

    async fn verify_password(&self, password: SecretString, phc_hash: String) -> AuthResult<()> {
        self.hasher.verify_password(password, phc_hash).await
    }

    async fn check_sign_in(
        &self,
        password: SecretString,
        stored_hash: Option<String>,
    ) -> AuthResult<PasswordCheck> {
        self.hasher.check_sign_in(password, stored_hash).await
    }
}

impl OAuthIdpClient for StandardProviders {
    async fn exchange_and_verify(
        &self,
        provider: &OAuthProviderConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&SecretString>,
        expected_nonce: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<VerifiedExternalIdentity> {
        self.oauth
            .exchange_and_verify(
                provider,
                code,
                redirect_uri,
                code_verifier,
                expected_nonce,
                now,
            )
            .await
    }
}

impl PasskeyCeremonyProvider for StandardProviders {
    fn rp_id(&self) -> &str {
        self.passkeys.rp_id()
    }

    fn start_registration(
        &self,
        person_id: Uuid,
        username: &str,
        display_name: &str,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<(Value, Value)> {
        self.passkeys
            .start_registration(person_id, username, display_name, existing_passkeys)
    }

    fn finish_registration(
        &self,
        credential_payload: Value,
        stored_state_json: Value,
    ) -> AuthResult<CompletedPasskeyRegistration> {
        self.passkeys
            .finish_registration(credential_payload, stored_state_json)
    }

    fn start_authentication(
        &self,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<(Value, Value)> {
        self.passkeys.start_authentication(existing_passkeys)
    }

    fn start_decoy_authentication(&self) -> AuthResult<Value> {
        self.passkeys.start_decoy_authentication()
    }

    fn finish_authentication(
        &self,
        credential_payload: Value,
        stored_state_json: Value,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<CompletedPasskeyAuthentication> {
        self.passkeys.finish_authentication(
            credential_payload,
            stored_state_json,
            existing_passkeys,
        )
    }
}
