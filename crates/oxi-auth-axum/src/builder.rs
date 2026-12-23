//! Builds [`AuthRouterState`] from what only the project knows and safe values for the rest.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use chrono::Duration;
use oxi_auth_core::contact::DefaultCountry;
use oxi_auth_core::dpop::DpopMode;
use oxi_auth_core::erasure::{DynErasureJournal, ErasureJournal};
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::jwt::{Ed25519JwtEngine, validate_access_ring_cookie_budget};
use oxi_auth_core::keys::KeyRings;
use oxi_auth_core::merge::{AllowMerges, DEFAULT_UNDO_DAYS, DynMergePolicy, MergePolicy};
use oxi_auth_core::oauth::OAuthProviderConfig;
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::{
    AccessKeyStore, AgentStore, AsyncPasswordHasher, AttemptStore, AuditStore, ChallengeGate,
    ConsentPolicy, ConsentStore, ContactStore, CredentialStore, DelegationStore, DynAccessKeyStore,
    DynAgentStore, DynAsyncPasswordHasher, DynAttemptStore, DynAuditStore, DynChallengeGate,
    DynConsentPolicy, DynConsentStore, DynContactStore, DynCredentialStore, DynDelegationStore,
    DynErasureStore, DynFactorStore, DynInvitationStore, DynLetterStore, DynMailSender,
    DynManagementStore, DynMembershipStore, DynMergeStore, DynOAuthIdpClient, DynOlderSessionStore,
    DynOlderSessionVerifier, DynOneTimeStore, DynPasskeyCeremonyProvider, DynPeopleStore,
    DynPersonFinder, DynPhoneSender, DynPlaceStore, DynRecoveryStore, DynRoleStore,
    DynScreenPinStore, DynServiceStore, DynSessionStore, DynTrustedPlaceStore, ErasureStore,
    FactorStore, InvitationStore, LetterStore, MailSender, ManagementStore, MembershipStore,
    MergeStore, NoDocuments, NoopChallengeGate, OAuthIdpClient, OlderSessionStore,
    OlderSessionVerifier, OneTimeStore, PasskeyCeremonyProvider, PeopleStore, PersonFinder,
    PhoneSender, PlaceStore, RecoveryStore, RoleStore, ScreenPinStore, ServiceStore, SessionStore,
    TrustedPlaceStore,
};
use oxi_auth_core::preflight::{CookieBudgetPolicy, worst_case_amr_for_server};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::refresh::RefreshLimits;
use oxi_auth_core::screen_pin::{PinLength, ScreenPinPolicy, ScreenPins};
use oxi_auth_core::session::BffSigningKey;
use oxi_auth_core::sign_in::{FirstStep, Network, SignInRules};
use oxi_auth_core::totp::{DEFAULT_MFA_CHALLENGE_TTL_SECS, TotpAlgorithm, TotpConfig, TotpEngine};
use oxi_auth_core::{
    AuthError, AuthResult, Clock, SecretString, SystemClock, validate_deployment_realm,
};
use uuid::Uuid;

use crate::background::Background;
use crate::cookies::{AccessTokenCookie, SessionCookie};
use crate::cross_site::CrossSiteProtection;
use crate::sites::Sites;
use crate::state::{AuthRouterState, TelegramBotConfig, TrustedProxyNet};

const MIN_SALT_CHARS: usize = 16;

/// Longest allowed idle or absolute session lifetime (365 days). Prevents timestamp arithmetic
/// overflow when signing in or rotating refresh tokens.
pub const MAX_SESSION_TTL: Duration = Duration::days(365);
const DEFAULT_SERVICE_NAME: &str = "oxi-auth";
const MAX_REFRESH_TTL: Duration = Duration::days(365);

/// A store that keeps everything the router needs. `PgAuthStore` is one.
pub trait AuthStore:
    PeopleStore
    + ContactStore
    + LetterStore
    + RecoveryStore
    + MembershipStore
    + CredentialStore
    + FactorStore
    + ScreenPinStore
    + PlaceStore
    + RoleStore
    + ManagementStore
    + AgentStore
    + DelegationStore
    + InvitationStore
    + ServiceStore
    + AccessKeyStore
    + SessionStore
    + TrustedPlaceStore
    + OlderSessionStore
    + AttemptStore
    + OneTimeStore
    + ConsentStore
    + MergeStore
    + ErasureStore
    + AuditStore
    + Clone
    + 'static
{
}

impl<S> AuthStore for S where
    S: PeopleStore
        + ContactStore
        + LetterStore
        + RecoveryStore
        + MembershipStore
        + CredentialStore
        + FactorStore
        + ScreenPinStore
        + PlaceStore
        + RoleStore
        + ManagementStore
        + AgentStore
        + DelegationStore
        + InvitationStore
        + ServiceStore
        + AccessKeyStore
        + SessionStore
        + TrustedPlaceStore
        + OlderSessionStore
        + AttemptStore
        + OneTimeStore
        + ConsentStore
        + MergeStore
        + ErasureStore
        + AuditStore
        + Clone
        + 'static
{
}

/// Password hashing, external sign-in, and passkeys. `StandardProviders` of
/// `oxi-auth-providers` is one.
pub trait AuthProviders:
    AsyncPasswordHasher + OAuthIdpClient + PasskeyCeremonyProvider + Clone + 'static
{
}

impl<P> AuthProviders for P where
    P: AsyncPasswordHasher + OAuthIdpClient + PasskeyCeremonyProvider + Clone + 'static
{
}

/// What only the project knows. Nothing here has a value that is safe for everybody, so leaving
/// one out does not compile.
pub struct AuthSetup<S, P> {
    pub store: S,
    pub providers: P,
    pub keys: KeyRings,
    /// Server secret mixed into keyed one-time email codes and screen PINs. At least 16 characters, never changed.
    pub pseudonym_salt: SecretString,
    /// The rules for new passwords, with the file of breached ones.
    pub password_gate: PasswordGate,
    /// Where the routes are reached from outside, with the path they are nested under:
    /// `https://pedal.example/auth/riders`.
    pub public_base_url: String,
    /// Every address people open. [`Sites::single`] when there is one.
    pub sites: Sites,
    /// What people see in an authenticator application.
    pub title: String,
    /// Begins with `__Host-`. Two routers on one address need two names, or signing in to one
    /// signs out of the other.
    pub session_cookie: String,
    /// Where a phone number without `+` is from.
    pub phone_country: DefaultCountry,
}

/// Made by [`AuthRouterState::builder`].
#[must_use = "nothing is built before `build`"]
pub struct AuthBuilder<S, P> {
    pub(crate) setup: AuthSetup<S, P>,
    pub(crate) issuer: Option<String>,
    pub(crate) audience: Option<String>,
    service_name: String,
    pub(crate) deployment_realm: Option<String>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) access_token_ttl: Duration,
    pub(crate) access_token_cookie: Option<String>,
    pub(crate) refresh_idle_ttl: Duration,
    pub(crate) refresh_absolute_ttl: Duration,
    trusted_proxies: Vec<TrustedProxyNet>,
    people_rules: PeopleRules,
    cross_site: Option<CrossSiteProtection>,
    pub(crate) oauth_providers: BTreeMap<String, OAuthProviderConfig>,
    pub(crate) telegram_bots: BTreeMap<String, TelegramBotConfig>,
    pub(crate) finders: BTreeMap<String, Arc<DynPersonFinder<'static>>>,
    bff_signing_keys: Vec<BffSigningKey>,
    attempts: Option<Arc<DynAttemptStore<'static>>>,
    pub(crate) mail_sender: Option<Arc<DynMailSender<'static>>>,
    pub(crate) sign_in_rules: SignInRules,
    trusted_networks: Vec<Network>,
    screen_pin_length: PinLength,
    screen_pin_policy: ScreenPinPolicy,
    pub(crate) phone_sender: Option<Arc<DynPhoneSender<'static>>>,
    consent_policy: Option<Arc<DynConsentPolicy<'static>>>,
    merge_policy: Option<Arc<DynMergePolicy<'static>>>,
    merge_undo_for: Duration,
    older_session_verifier: Option<Arc<DynOlderSessionVerifier<'static>>>,
    erasure_journal: Option<Arc<DynErasureJournal<'static>>>,
    pub(crate) erasure_base_mark: Option<Uuid>,
    password_limits: Option<GuessLimits>,
    second_factor_limits: Option<GuessLimits>,
    mfa_rate_limit: RateLimitPolicy,
    refresh_rate_limit: RateLimitPolicy,
    network_failures: RateLimitPolicy,
    network_requests: RateLimitPolicy,
    own_name_rate_limit: RateLimitPolicy,
    own_name_network_limit: Option<RateLimitPolicy>,
    password_hasher: Option<Arc<DynAsyncPasswordHasher<'static>>>,
    pub(crate) factors: Option<Arc<DynFactorStore<'static>>>,
    credentials: Option<Arc<DynCredentialStore<'static>>>,
    pub(crate) sessions: Option<Arc<DynSessionStore<'static>>>,
    services: Option<Arc<DynServiceStore<'static>>>,
    access_keys: Option<Arc<DynAccessKeyStore<'static>>>,
    challenge_gate: Option<Arc<DynChallengeGate<'static>>>,
    pub(crate) dpop_mode: DpopMode,
}

impl<S, P> fmt::Debug for AuthBuilder<S, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthBuilder")
            .field("public_base_url", &self.setup.public_base_url)
            .field("service_name", &self.service_name)
            .finish_non_exhaustive()
    }
}

impl AuthRouterState {
    /// Everything that is not in `setup` has a safe value and a method to change it.
    pub fn builder<S: AuthStore, P: AuthProviders>(setup: AuthSetup<S, P>) -> AuthBuilder<S, P> {
        AuthBuilder {
            setup,
            issuer: None,
            audience: None,
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            deployment_realm: None,
            clock: Arc::new(SystemClock),
            access_token_ttl: Duration::minutes(15),
            access_token_cookie: None,
            refresh_idle_ttl: Duration::days(7),
            refresh_absolute_ttl: Duration::days(30),
            trusted_proxies: Vec::new(),
            people_rules: PeopleRules::default(),
            cross_site: None,
            oauth_providers: BTreeMap::new(),
            telegram_bots: BTreeMap::new(),
            finders: BTreeMap::new(),
            bff_signing_keys: Vec::new(),
            attempts: None,
            mail_sender: None,
            sign_in_rules: SignInRules::default(),
            trusted_networks: Vec::new(),
            screen_pin_length: PinLength::default(),
            screen_pin_policy: ScreenPinPolicy::default(),
            phone_sender: None,
            consent_policy: None,
            merge_policy: None,
            merge_undo_for: Duration::days(DEFAULT_UNDO_DAYS),
            older_session_verifier: None,
            erasure_journal: None,
            erasure_base_mark: None,
            password_limits: None,
            second_factor_limits: None,
            mfa_rate_limit: RateLimitPolicy::mfa_default(),
            refresh_rate_limit: RateLimitPolicy::refresh_default(),
            network_failures: RateLimitPolicy::network_failures_default(),
            network_requests: RateLimitPolicy::network_requests_default(),
            own_name_rate_limit: RateLimitPolicy::own_name_default(),
            own_name_network_limit: None,
            password_hasher: None,
            factors: None,
            credentials: None,
            sessions: None,
            services: None,
            access_keys: None,
            challenge_gate: None,
            dpop_mode: DpopMode::Disabled,
        }
    }
}

impl<S: AuthStore, P: AuthProviders> AuthBuilder<S, P> {
    /// `iss` of the tokens. Required.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// `aud` of the access tokens. Required. Two kinds of
    /// people never share it: a token of one would be accepted for the other.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Name of the service in telemetry: `[a-z0-9][a-z0-9._-]{0,63}`.
    pub fn service_name(mut self, name: impl Into<String>) -> Self {
        self.service_name = name.into();
        self
    }

    /// Goes into everything the module seals: what one realm sealed does not open in another.
    /// Required.
    pub fn deployment_realm(mut self, realm: impl Into<String>) -> Self {
        self.deployment_realm = Some(realm.into());
        self
    }

    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// How long an access token works, one minute to one hour. Without this 15 minutes.
    pub fn access_token_ttl(mut self, ttl: Duration) -> Self {
        self.access_token_ttl = ttl;
        self
    }

    /// How long a session lives without being used, and at most. Without this 7 and 30 days.
    pub fn session_length(mut self, idle: Duration, at_most: Duration) -> Self {
        self.refresh_idle_ttl = idle;
        self.refresh_absolute_ttl = at_most;
        self
    }

    /// Proxies whose `X-Forwarded-For` is believed. Without this none is, and behind a proxy all
    /// people share its address.
    pub fn trusted_proxies(mut self, proxies: Vec<TrustedProxyNet>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// What the project decides about these people. Without this no letters about new devices, no
    /// word about unknown addresses, and everybody changes their own addresses.
    pub fn people_rules(mut self, rules: PeopleRules) -> Self {
        self.people_rules = rules;
        self
    }

    /// Needed only when pages live on another address than the routes. Without this no other
    /// address may change anything.
    pub fn cross_site(mut self, protection: CrossSiteProtection) -> Self {
        self.cross_site = Some(protection);
        self
    }

    pub fn oauth_providers(mut self, providers: BTreeMap<String, OAuthProviderConfig>) -> Self {
        self.oauth_providers = providers;
        self
    }

    /// Add or replace a single external OAuth provider by id.
    pub fn oauth_provider(
        mut self,
        provider_id: impl Into<String>,
        config: OAuthProviderConfig,
    ) -> Self {
        self.oauth_providers.insert(provider_id.into(), config);
        self
    }

    pub fn telegram_bots(mut self, bots: BTreeMap<String, TelegramBotConfig>) -> Self {
        self.telegram_bots = bots;
        self
    }

    /// Add or replace a single Telegram Mini App bot configuration.
    pub fn telegram_bot(mut self, bot_id: impl Into<String>, config: TelegramBotConfig) -> Self {
        self.telegram_bots.insert(bot_id.into(), config);
        self
    }

    /// A way of the project to name a person, such as `"card"` for a member card. Open
    /// [`FirstStep::Own`] and [`FirstStep::EmailCode`] in [`Self::sign_in_rules`] as well.
    pub fn person_finder(
        mut self,
        way: impl Into<String>,
        finder: impl PersonFinder + 'static,
    ) -> Self {
        self.finders
            .insert(way.into(), Arc::from(DynPersonFinder::new_box(finder)));
        self
    }

    /// Keys of the project's own web server, which binds sessions to itself with them.
    pub fn bff_signing_keys(mut self, keys: Vec<BffSigningKey>) -> Self {
        self.bff_signing_keys = keys;
        self
    }

    /// Append a BFF sender-binding signing key.
    pub fn bff_signing_key(mut self, key: BffSigningKey) -> Self {
        self.bff_signing_keys.push(key);
        self
    }

    /// Replace the sites this router answers for.
    pub fn sites(mut self, sites: Sites) -> Self {
        self.setup.sites = sites;
        self
    }

    /// Replace the `__Host-` session refresh cookie name.
    pub fn session_cookie(mut self, name: impl Into<String>) -> Self {
        self.setup.session_cookie = name.into();
        self
    }

    /// Enable a browser `HttpOnly` cookie for Bearer access tokens using `name` (must start with
    /// `__Host-`). Disabled by default. Issuing a DPoP token clears this cookie and returns the
    /// token in the response body for use with `Authorization: DPoP`.
    ///
    /// Fails closed in [`Self::build`] with [`AuthError::InvalidConfig`] when the active or
    /// pending access-token signing key uses `ML-DSA-65`, whose signed JWT exceeds the 4096-byte
    /// RFC 6265 browser cookie limit. Use `ML-DSA-44` or `EdDSA` for browser cookie transport.
    pub fn access_token_cookie(mut self, name: impl Into<String>) -> Self {
        self.access_token_cookie = Some(name.into());
        self
    }

    /// Replace the signing, sealing, and refresh key rings.
    pub fn keys(mut self, keys: KeyRings) -> Self {
        self.setup.keys = keys;
        self
    }

    /// Replace the password admission gate.
    pub fn password_gate(mut self, gate: PasswordGate) -> Self {
        self.setup.password_gate = gate;
        self
    }

    /// Count attempts somewhere else than in the store, for example in Valkey.
    pub fn attempts(mut self, attempts: impl AttemptStore + 'static) -> Self {
        self.attempts = Some(Arc::from(DynAttemptStore::new_box(attempts)));
        self
    }

    /// Without this no letter is sent, and everything that needs one answers 503.
    pub fn mail_sender(mut self, sender: impl MailSender + 'static) -> Self {
        self.mail_sender = Some(Arc::from(DynMailSender::new_box(sender)));
        self
    }

    /// Without this every standard way works, and the second step of staff is a password and a code
    /// by email.
    pub fn sign_in_rules(mut self, rules: SignInRules) -> Self {
        self.sign_in_rules = rules;
        self
    }

    /// Project-wide trusted networks merged with each organization's own trusted networks.
    pub fn trusted_networks(mut self, networks: Vec<Network>) -> Self {
        self.trusted_networks = networks;
        self
    }

    /// Digits of a new screen PIN. Without this six.
    pub const fn screen_pin_length(mut self, length: PinLength) -> Self {
        self.screen_pin_length = length;
        self
    }

    /// Warning, pause, and revocation limits for wrong screen PIN attempts.
    /// Without this: 5 attempts, no warning threshold, no pause.
    pub const fn screen_pin_policy(mut self, policy: ScreenPinPolicy) -> Self {
        self.screen_pin_policy = policy;
        self
    }

    /// Remove a previously configured mail sender.
    pub fn without_mail_sender(mut self) -> Self {
        self.mail_sender = None;
        self
    }

    /// Without this no phone call or SMS is sent, and phone code endpoints answer 503.
    pub fn phone_sender(mut self, sender: impl PhoneSender + 'static) -> Self {
        self.phone_sender = Some(Arc::from(DynPhoneSender::new_box(sender)));
        self
    }

    /// Which documents a person has to accept, and who decides for a child. Without this nothing is
    /// asked for.
    pub fn consent_policy(mut self, policy: impl ConsentPolicy + 'static) -> Self {
        self.consent_policy = Some(Arc::from(DynConsentPolicy::new_box(policy)));
        self
    }

    /// Project rule about joining two records of one person. Without this, [`AllowMerges`] permits
    /// every merge the module allows.
    pub fn merge_policy(mut self, policy: impl MergePolicy + 'static) -> Self {
        self.merge_policy = Some(Arc::from(DynMergePolicy::new_box(policy)));
        self
    }

    /// Opt-in vendor-agnostic challenge gate evaluated on anonymous sensitive entry points before
    /// Argon2id hashing or email delivery. Defaults to [`NoopChallengeGate`].
    pub fn challenge_gate(mut self, gate: impl ChallengeGate + 'static) -> Self {
        self.challenge_gate = Some(Arc::from(DynChallengeGate::new_box(gate)));
        self
    }

    /// Opt-in RFC 9449 DPoP sender-constrained access token mode. Defaults to [`DpopMode::Disabled`].
    pub const fn dpop_mode(mut self, mode: DpopMode) -> Self {
        self.dpop_mode = mode;
        self
    }

    /// How long a merge can be undone. Without this, 30 days.
    pub fn merge_undo_for(mut self, undo_for: Duration) -> Self {
        self.merge_undo_for = undo_for;
        self
    }

    /// Verifies tokens of an older system during a move so mobile apps can exchange them once
    /// without signing in again. Omit once the move is finished.
    pub fn older_session_verifier(mut self, verifier: impl OlderSessionVerifier + 'static) -> Self {
        self.older_session_verifier = Some(Arc::from(DynOlderSessionVerifier::new_box(verifier)));
        self
    }

    /// External erasure journal checked by `/readyz` so a restored database stays not ready until
    /// replay finishes.
    pub fn erasure_journal(mut self, journal: impl ErasureJournal + 'static) -> Self {
        self.erasure_journal = Some(Arc::from(DynErasureJournal::new_box(journal)));
        self
    }

    /// Expected database mark compared against `erasure_base.mark` in `/readyz`.
    pub fn erasure_base_mark(mut self, mark: Uuid) -> Self {
        self.erasure_base_mark = Some(mark);
        self
    }

    /// Override guessing limits for password verification.
    pub fn password_limits(mut self, limits: GuessLimits) -> Self {
        self.password_limits = Some(limits);
        self
    }

    /// Override guessing limits for second-factor (TOTP / recovery code) verification.
    pub fn second_factor_limits(mut self, limits: GuessLimits) -> Self {
        self.second_factor_limits = Some(limits);
        self
    }

    /// Override the rate limit for second-factor enrollment and management routes.
    pub fn mfa_rate_limit(mut self, policy: RateLimitPolicy) -> Self {
        self.mfa_rate_limit = policy;
        self
    }

    /// Override the per-session refresh rate limit.
    pub fn refresh_rate_limit(mut self, policy: RateLimitPolicy) -> Self {
        self.refresh_rate_limit = policy;
        self
    }

    /// Override the per-network failure rate limit (default 200 per 15 minutes).
    /// Also applies to password and second-factor network failure budgets unless
    /// [`Self::password_limits`] or [`Self::second_factor_limits`] were explicitly overridden.
    pub fn network_failures(mut self, policy: RateLimitPolicy) -> Self {
        self.network_failures = policy;
        self
    }

    /// Override the per-network first-step request rate limit.
    pub fn network_requests(mut self, policy: RateLimitPolicy) -> Self {
        self.network_requests = policy;
        self
    }

    /// Override the per-name rate limit for `POST /v1/auth/own/{way}/start`.
    /// Defaults to 10 attempts per 15 minutes per name.
    pub fn own_name_rate_limit(mut self, policy: RateLimitPolicy) -> Self {
        self.own_name_rate_limit = policy;
        self
    }

    /// Override the per-network rate limit for `POST /v1/auth/own/{way}/start`.
    /// Falls back to [`Self::network_requests`] when unset.
    pub fn own_name_network_limit(mut self, policy: RateLimitPolicy) -> Self {
        self.own_name_network_limit = Some(policy);
        self
    }

    /// Override the password hasher independently of `setup.providers`.
    pub fn password_hasher(mut self, hasher: impl AsyncPasswordHasher + 'static) -> Self {
        self.password_hasher = Some(Arc::from(DynAsyncPasswordHasher::new_box(hasher)));
        self
    }

    /// Override the second-factor store independently of `setup.store`.
    pub fn factors(mut self, factors: impl FactorStore + 'static) -> Self {
        self.factors = Some(Arc::from(DynFactorStore::new_box(factors)));
        self
    }

    /// Override the credential store independently of `setup.store`.
    pub fn credentials(mut self, credentials: impl CredentialStore + 'static) -> Self {
        self.credentials = Some(Arc::from(DynCredentialStore::new_box(credentials)));
        self
    }

    /// Override the session store independently of `setup.store`.
    pub fn sessions(mut self, sessions: impl SessionStore + 'static) -> Self {
        self.sessions = Some(Arc::from(DynSessionStore::new_box(sessions)));
        self
    }

    /// Override the service store independently of `setup.store`.
    pub fn services(mut self, services: impl ServiceStore + 'static) -> Self {
        self.services = Some(Arc::from(DynServiceStore::new_box(services)));
        self
    }

    /// Override the access-key store independently of `setup.store`.
    pub fn access_keys(mut self, access_keys: impl AccessKeyStore + 'static) -> Self {
        self.access_keys = Some(Arc::from(DynAccessKeyStore::new_box(access_keys)));
        self
    }

    /// Checks everything that can be checked without a request.
    pub fn build(self) -> AuthResult<Arc<AuthRouterState>> {
        let AuthSetup {
            store,
            providers,
            keys,
            pseudonym_salt,
            password_gate,
            public_base_url,
            sites,
            title,
            session_cookie,
            phone_country,
        } = self.setup;
        if pseudonym_salt.len() < MIN_SALT_CHARS {
            return Err(AuthError::InvalidConfig(format!(
                "pseudonym salt must be at least {MIN_SALT_CHARS} characters"
            )));
        }
        let deployment_realm = match self.deployment_realm {
            Some(realm) => validate_deployment_realm(&realm)?.to_owned(),
            None => {
                return Err(AuthError::InvalidConfig(
                    "deployment_realm is required; call AuthBuilder::deployment_realm(...)"
                        .to_owned(),
                ));
            }
        };
        let (minute, hour) = (Duration::minutes(1), Duration::hours(1));
        if !(minute..=hour).contains(&self.access_token_ttl) {
            return Err(AuthError::InvalidConfig(
                "an access token lives from one minute to one hour".to_owned(),
            ));
        }
        let (min_session, max_session) = (Duration::minutes(5), MAX_SESSION_TTL);
        if !(min_session..=max_session).contains(&self.refresh_idle_ttl)
            || !(min_session..=max_session).contains(&self.refresh_absolute_ttl)
        {
            return Err(AuthError::InvalidConfig(
                "a session lives from five minutes to 365 days".to_owned(),
            ));
        }
        if self.refresh_idle_ttl.max(self.refresh_absolute_ttl) > MAX_REFRESH_TTL {
            return Err(AuthError::InvalidConfig(
                "a session lives at most 365 days".to_owned(),
            ));
        }
        self.people_rules.validate()?;
        self.sign_in_rules.validate()?;
        self.screen_pin_policy.validate()?;
        self.mfa_rate_limit.validate()?;
        self.refresh_rate_limit.validate()?;
        self.network_failures.validate()?;
        self.network_requests.validate()?;
        let password_limits = self.password_limits.unwrap_or_else(|| {
            GuessLimits::password().with_network_failures(self.network_failures)
        });
        let second_factor_limits = self.second_factor_limits.unwrap_or_else(|| {
            GuessLimits::second_factor().with_network_failures(self.network_failures)
        });
        password_limits.validate()?;
        second_factor_limits.validate()?;
        if self.merge_undo_for < Duration::zero() {
            return Err(AuthError::InvalidConfig(
                "a merge undo window must not be negative".to_owned(),
            ));
        }
        if self.own_name_rate_limit.max_requests == 0 || self.own_name_rate_limit.window_secs == 0 {
            return Err(AuthError::InvalidConfig(
                "own_name_rate_limit max_requests and window_secs must be > 0".to_owned(),
            ));
        }
        if let Some(limit) = self.own_name_network_limit
            && (limit.max_requests == 0 || limit.window_secs == 0)
        {
            return Err(AuthError::InvalidConfig(
                "own_name_network_limit max_requests and window_secs must be > 0".to_owned(),
            ));
        }
        for way in self.finders.keys() {
            if !is_valid_way_name(way) {
                return Err(AuthError::InvalidConfig(
                    "person_finder: way name must be 1 to 64 lowercase ASCII letters, digits, '-' or '_'"
                        .to_owned(),
                ));
            }
        }
        let own_open = self.sign_in_rules.is_open(FirstStep::Own);
        if own_open && self.finders.is_empty() {
            return Err(AuthError::InvalidConfig(
                "sign-in rules: own way is open without a person_finder".to_owned(),
            ));
        }
        if !own_open && !self.finders.is_empty() {
            return Err(AuthError::InvalidConfig(
                "person_finder requires FirstStep::Own in sign-in rules".to_owned(),
            ));
        }
        if own_open && !self.sign_in_rules.is_open(FirstStep::EmailCode) {
            return Err(AuthError::InvalidConfig(
                "sign-in rules: own way requires FirstStep::EmailCode".to_owned(),
            ));
        }
        if self.sign_in_rules.is_open(FirstStep::PhoneCode) && self.phone_sender.is_none() {
            return Err(AuthError::InvalidConfig(
                "phone sign-in is enabled without a phone sender".to_owned(),
            ));
        }
        if self.mail_sender.is_none() {
            tracing::warn!(
                name: "mail_not_configured",
                target: "oxi_auth.lifecycle",
                error_category = "config",
                "no mail sender: codes and invitations cannot be sent"
            );
        }
        if self.trusted_proxies.is_empty() {
            tracing::warn!(
                name: "trusted_proxies_empty",
                target: "oxi_auth.lifecycle",
                error_category = "config",
                "no trusted proxies: behind a reverse proxy all clients share its address for rate limiting"
            );
        }
        let consent_policy = self.consent_policy.unwrap_or_else(|| {
            tracing::info!(
                name: "consent_documents_none",
                target: "oxi_auth.lifecycle",
                "no consent policy: people are not asked to accept any document"
            );
            Arc::from(DynConsentPolicy::new_box(NoDocuments))
        });
        let issuer = self
            .issuer
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                AuthError::InvalidConfig(
                    "issuer is required; call AuthBuilder::issuer(...)".to_owned(),
                )
            })?;
        let audience = self
            .audience
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                AuthError::InvalidConfig(
                    "audience is required; call AuthBuilder::audience(...)".to_owned(),
                )
            })?;
        let jwt = Ed25519JwtEngine::new(
            Arc::clone(keys.access()),
            Arc::clone(keys.id()),
            issuer,
            audience,
        )?;
        let (access_token_cookie, cookie_budget_policy) = match self.access_token_cookie {
            Some(name) => {
                let cookie = AccessTokenCookie::new(name)?;
                let longest_oauth_kind_len = self
                    .oauth_providers
                    .values()
                    .map(|p| p.kind.as_str().len())
                    .max();
                let max_own_way_len = self.finders.keys().map(String::len).max();
                let amr = worst_case_amr_for_server(
                    &self.sign_in_rules,
                    longest_oauth_kind_len,
                    !self.telegram_bots.is_empty(),
                    max_own_way_len,
                );
                let policy = CookieBudgetPolicy::for_access_token_cookie(
                    cookie.name(),
                    issuer,
                    audience,
                    amr,
                    !self.telegram_bots.is_empty(),
                    self.dpop_mode != DpopMode::Disabled,
                );
                {
                    let access_ring = keys.access().read().map_err(|_| {
                        AuthError::InvalidConfig("signing key ring lock poisoned".to_owned())
                    })?;
                    validate_access_ring_cookie_budget(&access_ring, &policy)?;
                }
                (Some(cookie), Some(policy))
            }
            None => (None, None),
        };
        let cross_site = match self.cross_site {
            Some(protection) => protection,
            None => CrossSiteProtection::new([""; 0])?,
        };

        let attempts = self
            .attempts
            .unwrap_or_else(|| Arc::from(DynAttemptStore::new_box(store.clone())));
        let password_hasher: Arc<DynAsyncPasswordHasher<'static>> = self
            .password_hasher
            .unwrap_or_else(|| Arc::from(DynAsyncPasswordHasher::new_box(providers.clone())));
        let screen_pins = ScreenPins::new(
            Arc::from(DynScreenPinStore::new_box(store.clone())),
            Arc::clone(&attempts),
            Arc::clone(&password_hasher),
            pseudonym_salt.clone(),
            self.screen_pin_length,
        )
        .with_policy(self.screen_pin_policy)?;

        Ok(Arc::new(AuthRouterState {
            service_name: self.service_name,
            deployment_realm,
            pseudonym_salt,
            clock: self.clock,
            jwt,
            sealing_keys: Arc::clone(keys.sealing()),
            refresh_keys: Arc::clone(keys.refresh()),
            refresh_limits: RefreshLimits::default(),
            public_base_url,
            bff_signing_keys: self.bff_signing_keys,
            access_token_ttl: self.access_token_ttl,
            refresh_idle_ttl: self.refresh_idle_ttl,
            refresh_absolute_ttl: self.refresh_absolute_ttl,
            mfa_challenge_ttl: Duration::seconds(DEFAULT_MFA_CHALLENGE_TTL_SECS),
            refresh_cookie: SessionCookie::new(
                session_cookie,
                self.refresh_idle_ttl
                    .min(self.refresh_absolute_ttl)
                    .num_seconds(),
            )?,
            access_token_cookie,
            cookie_budget_policy,
            password_limits,
            second_factor_limits,
            mfa_rate_limit: self.mfa_rate_limit,
            refresh_rate_limit: self.refresh_rate_limit,
            network_failures: self.network_failures,
            network_requests: self.network_requests,
            own_name_rate_limit: self.own_name_rate_limit,
            own_name_network_limit: self.own_name_network_limit,
            trusted_proxies: self.trusted_proxies,
            sites,
            people_rules: self.people_rules,
            phone_country,
            cross_site,
            oauth_providers: self.oauth_providers,
            telegram_bots: self.telegram_bots,
            finders: self.finders,
            background: Background::default(),
            people: Arc::from(DynPeopleStore::new_box(store.clone())),
            memberships: Arc::from(DynMembershipStore::new_box(store.clone())),
            contacts: Arc::from(DynContactStore::new_box(store.clone())),
            letters: Arc::from(DynLetterStore::new_box(store.clone())),
            recovery: Arc::from(DynRecoveryStore::new_box(store.clone())),
            credentials: self
                .credentials
                .unwrap_or_else(|| Arc::from(DynCredentialStore::new_box(store.clone()))),
            factors: self
                .factors
                .unwrap_or_else(|| Arc::from(DynFactorStore::new_box(store.clone()))),
            places: Arc::from(DynPlaceStore::new_box(store.clone())),
            roles: Arc::from(DynRoleStore::new_box(store.clone())),
            management: Arc::from(DynManagementStore::new_box(store.clone())),
            agents: Arc::from(DynAgentStore::new_box(store.clone())),
            delegations: Arc::from(DynDelegationStore::new_box(store.clone())),
            invitations: Arc::from(DynInvitationStore::new_box(store.clone())),
            services: self
                .services
                .unwrap_or_else(|| Arc::from(DynServiceStore::new_box(store.clone()))),
            access_keys: self
                .access_keys
                .unwrap_or_else(|| Arc::from(DynAccessKeyStore::new_box(store.clone()))),
            sessions: self
                .sessions
                .unwrap_or_else(|| Arc::from(DynSessionStore::new_box(store.clone()))),
            older_sessions: Arc::from(DynOlderSessionStore::new_box(store.clone())),
            older_session_verifier: self.older_session_verifier,
            trusted_places: Arc::from(DynTrustedPlaceStore::new_box(store.clone())),
            trusted_networks: self.trusted_networks,
            attempts,
            one_time: Arc::from(DynOneTimeStore::new_box(store.clone())),
            consents: Arc::from(DynConsentStore::new_box(store.clone())),
            consent_policy,
            merges: Arc::from(DynMergeStore::new_box(store.clone())),
            merge_policy: self
                .merge_policy
                .unwrap_or_else(|| Arc::from(DynMergePolicy::new_box(AllowMerges))),
            merge_undo_for: self.merge_undo_for,
            erasure: Arc::from(DynErasureStore::new_box(store.clone())),
            erasure_journal: self.erasure_journal,
            erasure_base_mark: self.erasure_base_mark,
            audit: Arc::from(DynAuditStore::new_box(store)),
            password_hasher,
            password_gate,
            sign_in_rules: self.sign_in_rules,
            screen_pins,
            mail_sender: self.mail_sender,
            phone_sender: self.phone_sender,
            oauth_idp: Arc::from(DynOAuthIdpClient::new_box(providers.clone())),
            passkeys: Arc::from(DynPasskeyCeremonyProvider::new_box(providers)),
            totp: TotpEngine::new(TotpConfig::new(title, TotpAlgorithm::Sha1)?),
            challenge_gate: self
                .challenge_gate
                .unwrap_or_else(|| Arc::from(DynChallengeGate::new_box(NoopChallengeGate))),
            dpop_mode: self.dpop_mode,
        }))
    }
}

fn is_valid_way_name(way: &str) -> bool {
    (1..=64).contains(&way.len())
        && way
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
