use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use chrono::Duration;
use ed25519_dalek::VerifyingKey;
use oxi_auth_core::address_code::AddressCodePolicy;
use oxi_auth_core::clock::{Clock, SystemClock};
use oxi_auth_core::contact::DefaultCountry;
use oxi_auth_core::dpop::DpopMode;
use oxi_auth_core::erasure::DynErasureJournal;
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::jwt::Ed25519JwtEngine;
use oxi_auth_core::keys::SigningAlgorithm;
use oxi_auth_core::merge::DynMergePolicy;
use oxi_auth_core::oauth::{OAuthProviderConfig, TelegramEnvironment};
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::{
    DynAccessKeyStore, DynAgentStore, DynAsyncPasswordHasher, DynAttemptStore, DynAuditStore,
    DynChallengeGate, DynConsentPolicy, DynConsentStore, DynContactStore, DynCredentialStore,
    DynDelegationStore, DynErasureStore, DynFactorStore, DynInvitationStore, DynLetterStore,
    DynMailSender, DynManagementStore, DynMembershipStore, DynMergeStore, DynOAuthIdpClient,
    DynOlderSessionStore, DynOlderSessionVerifier, DynOneTimeStore, DynPasskeyCeremonyProvider,
    DynPeopleStore, DynPersonFinder, DynPhoneSender, DynPlaceStore, DynRecoveryStore, DynRoleStore,
    DynServiceStore, DynSessionStore, DynTrustedPlaceStore, LetterDelivery,
};
use oxi_auth_core::preflight::{
    CookieBudgetPolicy, MAX_WORST_CASE_CLIENT_ID_BYTES, evaluate_cookie_budget,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::refresh::RefreshLimits;
use oxi_auth_core::screen_pin::ScreenPins;
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::BffSigningKey;
use oxi_auth_core::sign_in::{Network, SignInRules};
use oxi_auth_core::totp::TotpEngine;
use uuid::Uuid;

use crate::background::Background;
use crate::cookies::{AccessTokenCookie, SessionCookie};
use crate::cross_site::CrossSiteProtection;
use crate::sites::Sites;

/// Explicit trusted reverse-proxy IP address or CIDR range allowlist entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProxyNet {
    V4 { network: Ipv4Addr, prefix_len: u8 },
    V6 { network: Ipv6Addr, prefix_len: u8 },
}

impl TrustedProxyNet {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4 {
                network: v4,
                prefix_len: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: v6,
                prefix_len: 128,
            },
        }
    }

    pub fn contains(&self, candidate: &IpAddr) -> bool {
        match (*self, candidate.to_canonical()) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(ip),
            ) => {
                if prefix_len > 32 {
                    return false;
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    u32::MAX
                        .checked_shl(32u32.saturating_sub(u32::from(prefix_len)))
                        .unwrap_or(0)
                };
                (u32::from(ip) & mask) == (u32::from(network) & mask)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(ip),
            ) => {
                if prefix_len > 128 {
                    return false;
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    u128::MAX
                        .checked_shl(128u32.saturating_sub(u32::from(prefix_len)))
                        .unwrap_or(0)
                };
                (u128::from(ip) & mask) == (u128::from(network) & mask)
            }
            _ => false,
        }
    }
}

impl From<IpAddr> for TrustedProxyNet {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl fmt::Display for TrustedProxyNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
        }
    }
}

impl FromStr for TrustedProxyNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|e| format!("invalid proxy CIDR IP '{ip_part}': {e}"))?;
            let prefix_len: u8 = prefix_part
                .parse()
                .map_err(|e| format!("invalid proxy CIDR prefix '{prefix_part}': {e}"))?;
            match ip {
                IpAddr::V4(v4) if prefix_len <= 32 => Ok(Self::V4 {
                    network: v4,
                    prefix_len,
                }),
                IpAddr::V6(v6) if prefix_len <= 128 => {
                    if let Some(v4) = v6.to_ipv4_mapped()
                        && prefix_len >= 96
                    {
                        Ok(Self::V4 {
                            network: v4,
                            prefix_len: prefix_len - 96,
                        })
                    } else {
                        Ok(Self::V6 {
                            network: v6,
                            prefix_len,
                        })
                    }
                }
                _ => Err(format!("CIDR prefix /{prefix_len} out of range for {ip}")),
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid proxy IP '{trimmed}': {e}"))?;
            Ok(Self::from_ip(ip))
        }
    }
}

/// Telegram bot whose Mini App may sign people in, by HMAC or by the third-party Ed25519 signature.
#[derive(Clone)]
pub struct TelegramBotConfig {
    pub bot_id: String,
    pub bot_token: SecretString,
    /// Servers the bot lives on. People of the test servers are other people.
    pub environment: TelegramEnvironment,
    pub third_party_ed25519_pubkey: VerifyingKey,
    pub max_age_secs: i64,
}

impl fmt::Debug for TelegramBotConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramBotConfig")
            .field("bot_id", &self.bot_id)
            .field("bot_token", &"[REDACTED]")
            .field("environment", &self.environment)
            .field("max_age_secs", &self.max_age_secs)
            .finish()
    }
}

/// Shared application state powering the embeddable `oxi-auth-axum` router.
///
/// Built exclusively via [`AuthRouterState::builder`]. All fields are private to this crate so
/// adding new configuration or ports after `0.2.0` never breaks downstream projects.
#[derive(Clone)]
pub struct AuthRouterState {
    pub(crate) service_name: String,
    pub(crate) deployment_realm: String,
    pub(crate) pseudonym_salt: SecretString,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) jwt: Ed25519JwtEngine,
    pub(crate) sealing_keys: Arc<RwLock<SealingKeyRing>>,
    /// Signs refresh tokens. Keys of its own: changing them signs people out and touches nothing
    /// else.
    pub(crate) refresh_keys: Arc<RwLock<SealingKeyRing>>,
    /// How long a client that lost an answer may ask again.
    pub(crate) refresh_limits: RefreshLimits,
    /// Canonical public base URL used to verify BFF `htu` targets (e.g. `https://auth.example.test`).
    pub(crate) public_base_url: String,
    /// Configured BFF HMAC-SHA256 signing keys for verified `X-Oxi-Bff-Proof` sender binding.
    pub(crate) bff_signing_keys: Vec<BffSigningKey>,
    pub(crate) access_token_ttl: Duration,
    pub(crate) refresh_idle_ttl: Duration,
    pub(crate) refresh_absolute_ttl: Duration,
    pub(crate) mfa_challenge_ttl: Duration,
    pub(crate) refresh_cookie: SessionCookie,
    pub(crate) access_token_cookie: Option<AccessTokenCookie>,
    pub(crate) cookie_budget_policy: Option<CookieBudgetPolicy>,
    /// Attempts to guess a password.
    pub(crate) password_limits: GuessLimits,
    /// Attempts to guess a TOTP or recovery code.
    pub(crate) second_factor_limits: GuessLimits,
    /// Requests to enroll or change a second factor.
    pub(crate) mfa_rate_limit: RateLimitPolicy,
    /// Refreshes of one session.
    pub(crate) refresh_rate_limit: RateLimitPolicy,
    /// Failures of one network in one area, such as unknown tokens. Only failures count.
    pub(crate) network_failures: RateLimitPolicy,
    /// First steps one network may start, such as a sign-in with an external provider.
    pub(crate) network_requests: RateLimitPolicy,
    /// Attempts to start own-name sign-in for one project-defined name (for example a card number).
    pub(crate) own_name_rate_limit: RateLimitPolicy,
    /// Optional per-network override for own-name sign-in starts; falls back to `network_requests`.
    pub(crate) own_name_network_limit: Option<RateLimitPolicy>,
    pub(crate) trusted_proxies: Vec<TrustedProxyNet>,
    /// Addresses the server answers for.
    pub(crate) sites: Sites,
    pub(crate) people_rules: PeopleRules,
    /// Country in which a phone number typed without `+` is read.
    pub(crate) phone_country: DefaultCountry,
    /// Refuses changes requested by pages of other sites, on every route.
    pub(crate) cross_site: CrossSiteProtection,
    pub(crate) oauth_providers: BTreeMap<String, OAuthProviderConfig>,
    pub(crate) telegram_bots: BTreeMap<String, TelegramBotConfig>,
    /// Project-provided name lookups (such as member card numbers), keyed by the route way name.
    pub(crate) finders: BTreeMap<String, Arc<DynPersonFinder<'static>>>,
    /// Bounded work that runs after an answer has been returned (lookups and emails).
    pub(crate) background: Background,
    pub(crate) people: Arc<DynPeopleStore<'static>>,
    pub(crate) memberships: Arc<DynMembershipStore<'static>>,
    pub(crate) contacts: Arc<DynContactStore<'static>>,
    pub(crate) credentials: Arc<DynCredentialStore<'static>>,
    pub(crate) letters: Arc<DynLetterStore<'static>>,
    pub(crate) recovery: Arc<DynRecoveryStore<'static>>,
    pub(crate) factors: Arc<DynFactorStore<'static>>,
    pub(crate) places: Arc<DynPlaceStore<'static>>,
    pub(crate) roles: Arc<DynRoleStore<'static>>,
    pub(crate) management: Arc<DynManagementStore<'static>>,
    pub(crate) invitations: Arc<DynInvitationStore<'static>>,
    pub(crate) services: Arc<DynServiceStore<'static>>,
    pub(crate) access_keys: Arc<DynAccessKeyStore<'static>>,
    pub(crate) agents: Arc<DynAgentStore<'static>>,
    pub(crate) delegations: Arc<DynDelegationStore<'static>>,
    pub(crate) sessions: Arc<DynSessionStore<'static>>,
    pub(crate) older_sessions: Arc<DynOlderSessionStore<'static>>,
    /// Project verifier for tokens from an older system during migration. `None` closes exchange.
    pub(crate) older_session_verifier: Option<Arc<DynOlderSessionVerifier<'static>>>,
    pub(crate) trusted_places: Arc<DynTrustedPlaceStore<'static>>,
    /// Project-wide trusted networks merged with organization networks when checking `only_from_trusted`.
    pub(crate) trusted_networks: Vec<Network>,
    pub(crate) attempts: Arc<DynAttemptStore<'static>>,
    pub(crate) one_time: Arc<DynOneTimeStore<'static>>,
    pub(crate) consents: Arc<DynConsentStore<'static>>,
    /// Documents the project asks for. [`oxi_auth_core::ports::NoDocuments`] asks for none.
    pub(crate) consent_policy: Arc<DynConsentPolicy<'static>>,
    pub(crate) merges: Arc<DynMergeStore<'static>>,
    /// Project rule about joining records. [`oxi_auth_core::merge::AllowMerges`] allows every
    /// merge the module permits.
    pub(crate) merge_policy: Arc<DynMergePolicy<'static>>,
    /// How long a merge can be undone.
    pub(crate) merge_undo_for: Duration,
    pub(crate) erasure: Arc<DynErasureStore<'static>>,
    /// Optional external erasure journal checked by `/readyz` to detect restored databases.
    pub(crate) erasure_journal: Option<Arc<DynErasureJournal<'static>>>,
    /// Optional expected database mark compared against `erasure_base.mark` in `/readyz`.
    pub(crate) erasure_base_mark: Option<Uuid>,
    pub(crate) audit: Arc<DynAuditStore<'static>>,
    pub(crate) password_hasher: Arc<DynAsyncPasswordHasher<'static>>,
    /// The only way to set a password. Every room where a person chooses one goes through it.
    pub(crate) password_gate: PasswordGate,
    /// Which ways to sign in work here, and what a second step is.
    pub(crate) sign_in_rules: SignInRules,
    pub(crate) screen_pins: ScreenPins,
    pub(crate) mail_sender: Option<Arc<DynMailSender<'static>>>,
    pub(crate) phone_sender: Option<Arc<DynPhoneSender<'static>>>,
    pub(crate) oauth_idp: Arc<DynOAuthIdpClient<'static>>,
    pub(crate) passkeys: Arc<DynPasskeyCeremonyProvider<'static>>,
    pub(crate) totp: TotpEngine,
    pub(crate) challenge_gate: Arc<DynChallengeGate<'static>>,
    pub(crate) dpop_mode: DpopMode,
}

impl AuthRouterState {
    pub fn system_clock() -> Arc<dyn Clock> {
        Arc::new(SystemClock)
    }

    /// Service alias emitted in health probes and telemetry.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Deployment realm bound into HKDF-AEAD sealing contexts.
    #[must_use]
    pub fn deployment_realm(&self) -> &str {
        &self.deployment_realm
    }

    /// Clock used for token expiry, session windows, and TOTP verification.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Ed25519 JWT signing and verification engine.
    #[must_use]
    pub fn jwt(&self) -> &Ed25519JwtEngine {
        &self.jwt
    }

    /// Sites this router answers for.
    #[must_use]
    pub fn sites(&self) -> &Sites {
        &self.sites
    }

    /// Bounded background task runner draining post-response lookups and emails on shutdown.
    #[must_use]
    pub fn background(&self) -> Background {
        self.background.clone()
    }

    /// Per-name rate limit for `POST /v1/auth/own/{way}/start`.
    #[must_use]
    pub const fn own_name_rate_limit(&self) -> RateLimitPolicy {
        self.own_name_rate_limit
    }

    /// Effective per-network rate limit for `POST /v1/auth/own/{way}/start`.
    #[must_use]
    pub fn own_name_network_limit(&self) -> RateLimitPolicy {
        self.own_name_network_limit.unwrap_or(self.network_requests)
    }

    /// Cross-site request protection layer, reusable on host routes as well.
    #[must_use]
    pub fn cross_site(&self) -> &CrossSiteProtection {
        &self.cross_site
    }

    /// Session refresh cookie specification.
    #[must_use]
    pub fn refresh_cookie(&self) -> &SessionCookie {
        &self.refresh_cookie
    }

    /// Optional browser access-token cookie specification (`None` for header-only Bearer/DPoP mode).
    #[must_use]
    pub fn access_token_cookie(&self) -> Option<&AccessTokenCookie> {
        self.access_token_cookie.as_ref()
    }

    /// Unified 4096-byte browser cookie budget policy when access-token cookie transport is enabled.
    ///
    /// Pass to `KeyFile::with_cookie_budget` so `SIGHUP` reloads enforce the exact same worst-case
    /// size bound as startup and `doctor`.
    #[must_use]
    pub fn cookie_budget_policy(&self) -> Option<&CookieBudgetPolicy> {
        self.cookie_budget_policy.as_ref()
    }

    /// Maximum accepted interactive `client_id` byte length for the currently configured signing
    /// ring and browser cookie transport.
    pub(crate) fn effective_max_client_id_bytes(&self) -> usize {
        let Some(policy) = &self.cookie_budget_policy else {
            return MAX_WORST_CASE_CLIENT_ID_BYTES;
        };
        let Ok(ring) = self.jwt.access_key_ring().read() else {
            return policy.min_client_id_bytes;
        };
        let owned = ring.signing_and_staged_key_profiles();
        let refs: Vec<(&str, SigningAlgorithm)> = owned
            .iter()
            .map(|(kid, alg)| (kid.as_str(), *alg))
            .collect();
        match evaluate_cookie_budget(policy, &refs) {
            Ok(eval) => eval
                .effective_max_client_id_bytes
                .unwrap_or(policy.min_client_id_bytes),
            Err(_) => policy.min_client_id_bytes,
        }
    }

    /// Trusted reverse-proxy allowlist for `X-Forwarded-For` resolution.
    #[must_use]
    pub fn trusted_proxies(&self) -> &[TrustedProxyNet] {
        &self.trusted_proxies
    }

    /// Password admission gate enforcing length, weak-list, and local breach checks.
    #[must_use]
    pub fn password_gate(&self) -> &PasswordGate {
        &self.password_gate
    }

    /// Bounded async password hashing port.
    #[must_use]
    pub fn password_hasher(&self) -> &DynAsyncPasswordHasher<'static> {
        &self.password_hasher
    }

    /// Attempt counter store (e.g. for reopening unknown devices after support verification).
    #[must_use]
    pub fn attempts(&self) -> &DynAttemptStore<'static> {
        &self.attempts
    }

    /// One-time state store (e.g. for marking post-commit transactional address codes delivered).
    #[must_use]
    pub fn one_time(&self) -> &DynOneTimeStore<'static> {
        &self.one_time
    }

    /// Invitation store for organization onboarding flows.
    #[must_use]
    pub fn invitations(&self) -> &DynInvitationStore<'static> {
        &self.invitations
    }

    /// Role and assignment management store for organization administration flows.
    #[must_use]
    pub fn management(&self) -> &DynManagementStore<'static> {
        &self.management
    }

    /// Project consent policy deciding which documents are due.
    #[must_use]
    pub fn consent_policy(&self) -> &DynConsentPolicy<'static> {
        &self.consent_policy
    }

    /// RFC 6238 TOTP verification and provisioning engine.
    #[must_use]
    pub fn totp(&self) -> &TotpEngine {
        &self.totp
    }

    /// Whether a mail sender is configured.
    #[must_use]
    pub fn has_mail_sender(&self) -> bool {
        self.mail_sender.is_some()
    }

    /// Configured mail sender, if any, for delivering letters prepared inside a project transaction
    /// (such as `PendingAddressCodeMail`) strictly after commit.
    #[must_use]
    pub fn mail_sender(&self) -> Option<&Arc<DynMailSender<'static>>> {
        self.mail_sender.as_ref()
    }

    /// People rules configured on this router (such as `tells_unknown_address`).
    #[must_use]
    pub const fn people_rules(&self) -> PeopleRules {
        self.people_rules
    }

    /// Policy and key material for transactional `address_validation` codes inside
    /// `AuthTx<'_, Identity>`, guaranteed to match `POST /v1/auth/email-otp/{start,verify}` on
    /// this router without exposing raw `pseudonym_salt`.
    #[must_use]
    pub fn address_code_policy(&self) -> AddressCodePolicy {
        AddressCodePolicy::new(self.pseudonym_salt.clone())
            .with_sign_in_rules(self.sign_in_rules.clone())
            .with_people_rules(self.people_rules)
            .with_network_requests(self.network_requests)
            .with_network_failures(self.network_failures)
    }

    /// Whether a phone sender is configured.
    #[must_use]
    pub fn has_phone_sender(&self) -> bool {
        self.phone_sender.is_some()
    }

    /// Identifiers of configured external OAuth providers (without secrets).
    pub fn oauth_provider_ids(&self) -> impl Iterator<Item = &str> {
        self.oauth_providers.keys().map(String::as_str)
    }

    /// Identifiers of configured Telegram Mini App bots (without bot tokens).
    pub fn telegram_bot_ids(&self) -> impl Iterator<Item = &str> {
        self.telegram_bots.keys().map(String::as_str)
    }

    /// Ports and clock needed by `LetterCourier::from_delivery` to send queued security letters
    /// without reading individual fields of this state.
    #[must_use]
    pub fn letter_delivery(&self) -> LetterDelivery {
        LetterDelivery {
            store: Arc::clone(&self.letters),
            sender: self.mail_sender.clone(),
            clock: Arc::clone(&self.clock),
        }
    }

    /// Identifiers of configured BFF sender-binding keys (without HMAC secrets).
    pub fn bff_key_ids(&self) -> impl Iterator<Item = &str> {
        self.bff_signing_keys.iter().map(|k| k.bff_id.as_str())
    }

    /// Sign-in rules controlling permitted first steps, second-step policy, and confirmation window.
    #[must_use]
    pub fn sign_in_rules(&self) -> &SignInRules {
        &self.sign_in_rules
    }

    /// Screen PIN service for setting, removing, and checking per-person screen PINs.
    #[must_use]
    pub fn screen_pins(&self) -> &ScreenPins {
        &self.screen_pins
    }

    /// Configured per-network failure rate limit.
    #[must_use]
    pub const fn network_failures(&self) -> RateLimitPolicy {
        self.network_failures
    }

    /// Configured per-network first-step request rate limit.
    #[must_use]
    pub const fn network_requests(&self) -> RateLimitPolicy {
        self.network_requests
    }

    /// Configured guessing limits for password verification.
    #[must_use]
    pub const fn password_limits(&self) -> GuessLimits {
        self.password_limits
    }

    /// Configured guessing limits for second-factor verification.
    #[must_use]
    pub const fn second_factor_limits(&self) -> GuessLimits {
        self.second_factor_limits
    }

    /// Project-wide trusted networks merged with each organization's trusted networks.
    #[must_use]
    pub fn trusted_networks(&self) -> &[Network] {
        &self.trusted_networks
    }

    /// How long a completed record merge may be undone.
    #[must_use]
    pub const fn merge_undo_for(&self) -> Duration {
        self.merge_undo_for
    }

    /// Expected `erasure_base.mark` compared in `/readyz` when an erasure journal is configured.
    #[must_use]
    pub const fn erasure_base_mark(&self) -> Option<Uuid> {
        self.erasure_base_mark
    }

    /// Configured opt-in anti-bot / human challenge gate (defaults to `NoopChallengeGate`).
    #[must_use]
    pub fn challenge_gate(&self) -> &DynChallengeGate<'static> {
        &self.challenge_gate
    }

    /// Configured RFC 9449 DPoP enforcement mode (defaults to [`DpopMode::Disabled`]).
    #[must_use]
    pub const fn dpop_mode(&self) -> DpopMode {
        self.dpop_mode
    }
}

impl fmt::Debug for AuthRouterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRouterState")
            .field("service_name", &self.service_name)
            .field("deployment_realm", &self.deployment_realm)
            .field("issuer", &self.jwt.issuer())
            .field("audience", &self.jwt.audience())
            .field(
                "access_token_ttl_secs",
                &self.access_token_ttl.num_seconds(),
            )
            .field("oauth_provider_count", &self.oauth_providers.len())
            .field("telegram_bot_count", &self.telegram_bots.len())
            .field("finder_count", &self.finders.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    /// Every field of `AuthRouterState` stays closed (`pub(crate)` or private), so adding new
    /// configuration or ports after `0.2.0` can never break downstream projects.
    #[test]
    fn auth_router_state_has_no_public_fields() {
        let source = include_str!("state.rs");
        let after_head = source.split_once("pub struct AuthRouterState {");
        assert!(after_head.is_some(), "AuthRouterState struct definition");
        let body = after_head.and_then(|(_, rest)| rest.split_once("\n}"));
        assert!(body.is_some(), "AuthRouterState closing brace");

        let mut field_count = 0usize;
        let mut public_fields = Vec::new();
        if let Some((body, _)) = body {
            for line in body.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                    continue;
                }
                field_count += 1;
                if trimmed.starts_with("pub ") {
                    public_fields.push(trimmed.to_owned());
                }
            }
        }

        assert!(field_count > 20, "expected AuthRouterState fields");
        assert!(
            public_fields.is_empty(),
            "AuthRouterState must not expose bare `pub` fields: {public_fields:?}"
        );
    }
}
