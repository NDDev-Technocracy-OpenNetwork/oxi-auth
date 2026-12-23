#[cfg(test)]
#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

mod account;
mod breach_file;
mod database;
mod doctor;
mod erasure;
mod http;
mod import;
mod keys;
mod mail;
mod operator_key;
mod permissions;
mod sites;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use axum::http::Uri;
use chrono::{Duration, Utc};
use clap::{ArgAction, Args, Parser, Subcommand};
use oxi_auth_axum::telemetry::{
    ComplianceProfile, DeploymentSlot, OtlpConfig, TelemetryConfig, TelemetryGuard,
    TelemetryPerimeter, install_aws_lc_provider,
};
use oxi_auth_axum::{
    AuthRouterState, AuthSetup, CrossSiteProtection, OperatorDoor, Site, Sites, TelegramBotConfig,
    TrustedProxyNet, build_router,
};
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::{Contact, DefaultCountry};
use oxi_auth_core::erasure::Eraser;
use oxi_auth_core::import::ImportKey;
use oxi_auth_core::keys::validate_kid;
use oxi_auth_core::oauth::{OAuthProviderConfig, TelegramEnvironment, telegram_pinned_ed25519_key};
use oxi_auth_core::password::{Argon2Policy, PasswordEnrollmentContext};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PeopleRules, StartingRole};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, ErasureStore, EventsNotNeeded, MembershipStore, NewOrganization,
};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::secret::{SecretString, validate_deployment_realm};
use oxi_auth_core::session::BffSigningKey;
use oxi_auth_core::sign_in::{Network, SignInRules, trusted_computer_idle_duration};
use oxi_auth_pg::PgAuthStore;
use oxi_auth_pg::store::{ErasureWorkerConfig, module_erasure_steps};
use oxi_auth_providers::mail::LetterCourier;
use oxi_auth_providers::{
    HttpTlsOptions, KeyFile, PasskeyConfig, PooledOAuthIdpClient, ProjectMailSender,
    StandardProviders, TokioPasswordHasher, config_file, password_pool,
};
use oxi_auth_valkey::{AcceleratedAttempts, ValkeyAttemptStore};
use serde::Deserialize;
use uuid::Uuid;

use crate::database::{DatabaseArgs, MigrateArgs};
use crate::keys::{RevokeKeyArgs, RewrapSecretsArgs};

/// Standalone pure-Rust 2024 hexagonal authentication server composition root.
///
/// Wires `oxi-auth-pg` (PostgreSQL 19 row isolation), optional Valkey for limits, multi-`kid`
/// SOPS/tmpfs key rings, pooled async providers, and structured zero-PII telemetry (compliance-scrubbed stderr/OTLP + `TelemetryHttpLayer`).
/// ZERO `InMemory*` stores in production!
#[derive(Parser)]
#[command(name = "oxi-auth-server", version, about)]
struct ServerConfig {
    /// Optional maintenance subcommand (omit to run the HTTP auth server).
    #[command(subcommand)]
    command: Option<ServerCommand>,

    /// Socket address to bind (defaults to loopback-only 127.0.0.1:8085).
    #[arg(long, env = "OXI_AUTH_BIND", default_value = "127.0.0.1:8085")]
    bind: SocketAddr,

    /// Service alias emitted in /healthz and Layer-0 telemetry (`[a-z0-9][a-z0-9._-]{0,63}`).
    #[arg(long, env = "OXI_AUTH_SERVICE_NAME", default_value = "oxi-auth")]
    service_name: String,

    /// Deployment realm bound into HKDF-AEAD key derivation and AAD contexts.
    #[arg(long, env = "OXI_AUTH_DEPLOYMENT_REALM", global = true)]
    deployment_realm: Option<String>,

    /// Legal/residency compliance profile (`none`, `gdpr`, `kz-pd-strict`, `ru-fz152-strict`).
    #[arg(long, env = "OXI_AUTH_RESIDENCY", default_value = "gdpr")]
    residency: String,

    /// Optional deployment slot for telemetry resource attributes (`blue`, `green`, `canary`, `primary`, `worker`, `local`).
    #[arg(long, env = "OXI_AUTH_DEPLOYMENT_SLOT")]
    deployment_slot: Option<String>,

    /// Optional immutable release digest for telemetry resource attributes (e.g. `sha256:...`).
    #[arg(long, env = "OXI_AUTH_RELEASE_DIGEST")]
    release_digest: Option<String>,

    /// Token issuer URI (`iss` claim).
    #[arg(long, env = "OXI_AUTH_ISSUER")]
    issuer: Option<String>,

    /// Public base URL used for BFF `htu` verification (defaults to `--issuer`).
    #[arg(long, env = "OXI_AUTH_PUBLIC_BASE_URL")]
    public_base_url: Option<String>,

    /// Token audience (`aud` claim).
    #[arg(long, env = "OXI_AUTH_AUDIENCE")]
    audience: Option<String>,

    /// Path to a SOPS-rendered tmpfs JSON keyring file with multi-kid Ed25519 + HKDF-AEAD sealing keys.
    #[arg(long, env = "OXI_AUTH_KEYRING_FILE", global = true)]
    keyring_file: Option<PathBuf>,

    /// Optional path to a SOPS-rendered tmpfs JSON file defining OAuth providers, Telegram bots,
    /// BFF sender-binding keys, and mail delivery settings.
    #[arg(long, env = "OXI_AUTH_PROVIDERS_FILE")]
    providers_config_file: Option<PathBuf>,

    /// Optional path to a JSON file defining `SignInRules` (ways, order, address kinds, second-step
    /// policy, confirmation window, trusted place rule). Without this or `sign_in_rules` in
    /// `--providers-config-file`, safe defaults are used.
    #[arg(long, env = "OXI_AUTH_SIGN_IN_RULES_FILE")]
    sign_in_rules_file: Option<PathBuf>,

    /// Explicit allowlist of project-wide trusted networks (IPs or CIDRs) merged with each
    /// organization's trusted networks when checking `only_from_trusted` memberships.
    #[arg(long, env = "OXI_AUTH_TRUSTED_NETWORKS", value_delimiter = ',')]
    trusted_networks: Vec<Network>,

    /// Optional inactivity limit in days (`1..=3650`) after which unused trusted computers are
    /// automatically revoked by the background task. Omit to keep trusted computers until manually
    /// revoked.
    #[arg(long, env = "OXI_AUTH_TRUSTED_COMPUTER_IDLE_DAYS")]
    trusted_computer_idle_days: Option<u32>,

    /// Optional path to a SOPS-rendered tmpfs JSON file configuring the external S3 erasure
    /// journal (`oxi-auth-journal`). Enables background erasure execution and `/readyz` journal
    /// verification.
    #[arg(long, env = "OXI_AUTH_ERASURE_JOURNAL_FILE")]
    erasure_journal_file: Option<PathBuf>,

    /// Expected database mark (`erasure_base.mark`) for noticing a database restore on `/readyz`.
    #[arg(long, env = "OXI_AUTH_ERASURE_BASE_MARK")]
    erasure_base_mark: Option<Uuid>,

    /// Kind of people written into erasure journal lines (`SealWith::people`); defaults to the
    /// PostgreSQL schema name.
    #[arg(long, env = "OXI_AUTH_ERASURE_PEOPLE")]
    erasure_people: Option<String>,

    #[command(flatten)]
    database: DatabaseArgs,

    /// Optional Valkey 9.2 or newer (`redis://...` or `rediss://...`; redacted in Debug). It makes
    /// counting attempts cheaper; without it PostgreSQL counts them.
    #[arg(long, env = "OXI_AUTH_VALKEY_URL", hide_env_values = true)]
    valkey_url: Option<SecretString>,

    /// Valkey key namespace prefix.
    #[arg(long, env = "OXI_AUTH_VALKEY_PREFIX", default_value = "oxi_auth")]
    valkey_prefix: String,

    /// Path to a file containing the realm pseudonym salt (never hardcoded in production).
    #[arg(long, env = "OXI_AUTH_PSEUDONYM_SALT_FILE")]
    pseudonym_salt_file: Option<PathBuf>,

    /// Access token lifetime in seconds (bounded 60..=3600).
    #[arg(long, env = "OXI_AUTH_ACCESS_TTL_SECS", default_value_t = 900)]
    access_ttl_secs: i64,

    /// Optional `__Host-` browser cookie name for access-token transport. Omit for header-only
    /// `Authorization: Bearer` / `DPoP` transport. Fails closed at startup and on `SIGHUP` when
    /// `access_jwt.alg` is `ML-DSA-65` (exceeds the 4096-byte browser cookie limit).
    #[arg(long, env = "OXI_AUTH_ACCESS_TOKEN_COOKIE")]
    access_token_cookie: Option<String>,

    /// Refresh session idle lifetime in seconds.
    #[arg(
        long,
        env = "OXI_AUTH_REFRESH_IDLE_TTL_SECS",
        default_value_t = 604_800
    )]
    refresh_idle_ttl_secs: i64,

    /// Refresh session absolute lifetime in seconds.
    #[arg(
        long,
        env = "OXI_AUTH_REFRESH_ABSOLUTE_TTL_SECS",
        default_value_t = 2_592_000
    )]
    refresh_absolute_ttl_secs: i64,

    /// WebAuthn Relying Party ID.
    #[arg(long, env = "OXI_AUTH_RP_ID", default_value = "localhost")]
    rp_id: String,

    /// WebAuthn Relying Party Origin URL.
    #[arg(long, env = "OXI_AUTH_RP_ORIGIN")]
    rp_origin: Option<String>,

    /// Explicit allowlist of trusted reverse-proxy IPs or CIDRs permitted to supply `X-Forwarded-For`.
    #[arg(long, env = "OXI_AUTH_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxies: Vec<TrustedProxyNet>,

    /// Addresses of pages that live on another address than this server, `https://host[:port]`.
    /// Empty when pages and server share one address.
    #[arg(long, env = "OXI_AUTH_TRUSTED_ORIGINS", value_delimiter = ',')]
    trusted_origins: Vec<String>,

    /// Time zone of the people, for the time in letters, for example `UTC`.
    #[arg(long, env = "OXI_AUTH_TIME_ZONE", default_value = "UTC")]
    time_zone: String,

    /// Send a letter after a sign-in from a device the person has not used before. For employees.
    #[arg(long, env = "OXI_AUTH_NEW_DEVICE_LETTERS")]
    new_device_letters: bool,

    /// Say openly that nobody signs in with an address when a code is asked for. A stranger can
    /// then find out who has an account.
    #[arg(long, env = "OXI_AUTH_TELL_UNKNOWN_ADDRESS")]
    tell_unknown_address: bool,

    /// People do not change their own addresses, only an employee does it for them.
    #[arg(long, env = "OXI_AUTH_ADDRESSES_BY_EMPLOYEE_ONLY")]
    addresses_by_employee_only: bool,

    /// Country in which a phone number typed without `+` is read, two letters.
    #[arg(long, env = "OXI_AUTH_PHONE_COUNTRY", default_value = "KZ")]
    phone_country: DefaultCountry,

    /// Optional OTLP gRPC endpoint (e.g. `http://127.0.0.1:4317` or `https://otel.example.test:4317`).
    #[arg(long, env = "OXI_AUTH_OTLP_GRPC_ENDPOINT")]
    otlp_grpc_endpoint: Option<String>,

    /// Optional JSON file defining a `ProjectIsolated` `oxi-telemetry` perimeter allowlist.
    #[arg(long, env = "OXI_AUTH_TELEMETRY_PERIMETER_FILE")]
    telemetry_perimeter_file: Option<PathBuf>,

    /// File of breached passwords made by `breach-file collect`. The server does not start without it.
    #[arg(long, env = "OXI_AUTH_BREACH_FILE")]
    breach_file: Option<PathBuf>,

    /// Where Operator comes in: a Unix socket in a folder that only this server and one group enter.
    /// Without it there is no way in. Two servers side by side need two names.
    #[arg(long, env = "OXI_AUTH_OPERATOR_SOCKET")]
    operator_socket: Option<PathBuf>,

    /// Words of the project that may not make up a password: its names, brands, and products.
    #[arg(long, env = "OXI_AUTH_PASSWORD_WORDS", value_delimiter = ',')]
    password_words: Vec<String>,

    /// The smallest length of a new password, 8 or more. Without it 15, or 8 for people who must
    /// use a second factor.
    #[arg(long, env = "OXI_AUTH_PASSWORD_MIN_LENGTH")]
    password_min_length: Option<usize>,

    /// Let people sign in with hashes imported from an older project. Every sign-in then takes the
    /// time of the slowest accepted hash. Turn it off when no imported hashes are left.
    #[arg(long, env = "OXI_AUTH_IMPORTED_PASSWORDS")]
    imported_passwords: bool,

    /// How long a sign-in may wait for its password to be checked. Later ones get 503 at once.
    #[arg(
        long,
        env = "OXI_AUTH_PASSWORD_MAX_WAIT_SECS",
        default_value_t = password_pool::DEFAULT_MAX_WAIT.as_secs(),
        value_parser = clap::value_parser!(u64).range(1..=60)
    )]
    password_max_wait_secs: u64,

    /// How many passwords are checked at once. By default one per core, if a quarter of the memory
    /// is enough for them.
    #[arg(long, env = "OXI_AUTH_PASSWORD_PARALLEL")]
    password_parallel: Option<NonZeroUsize>,

    /// Maximum seconds a client may take to finish sending HTTP request headers (1..=60).
    #[arg(
        long,
        env = "OXI_AUTH_HEADER_READ_TIMEOUT_SECS",
        default_value_t = http::DEFAULT_HEADER_READ_TIMEOUT_SECS
    )]
    header_read_timeout_secs: u64,
}

#[derive(Subcommand, Debug)]
enum ServerCommand {
    /// Safely provision an initial tenant and owner account reading the password from a tmpfs secret file.
    /// Zero hardcoded default passwords; checks it like any new password before OWASP Argon2id hashing.
    Bootstrap(BootstrapArgs),
    /// Create or update the database schema of the module, its rights, and row rules.
    Migrate(MigrateArgs),
    /// Make or check the file of breached passwords.
    #[command(subcommand)]
    BreachFile(breach_file::BreachFileCommand),
    /// Permanently revoke a signing key for every running copy. Copies stop accepting it within seconds.
    RevokeKey(RevokeKeyArgs),
    /// Issue, replace, revoke, and list the keys of the role Operator. Nothing else can.
    #[command(subcommand)]
    OperatorKey(operator_key::OperatorKeyCommand),
    /// Re-encrypt stored TOTP secrets under the active sealing key in batches, or verify with
    /// `--check` that no secrets remain on an older key before removing it.
    RewrapSecrets(RewrapSecretsArgs),
    /// Help a person back into their account when nobody of their organization can.
    #[command(subcommand)]
    Account(account::AccountCommand),
    /// Look for emails and phone numbers whose lookup key the current rules would build
    /// differently, so that their owners are not found. Changes nothing. Run it after an upgrade.
    CheckContacts,
    /// Print the OpenAPI 3.1 schema for all auth HTTP endpoints as JSON to stdout.
    Openapi,
    /// Run preflight diagnostics (config, keys, cookie budget, database, erasure, file permissions).
    Doctor(doctor::DoctorArgs),
    /// Emergency commands for organization owners.
    #[command(subcommand)]
    Owner(OwnerCommand),
    /// Bring people from an older system, one line of JSON each on the standard input. The same
    /// input again changes nothing. Needs --pseudonym-salt-file.
    ImportPeople(import::ImportArgs),
    /// The older system is gone: forget what the imports wrote, and count the passwords that still
    /// come from it.
    FinishImport,
    /// Replay the external erasure journal after restoring the database from a backup copy.
    Recover(erasure::RecoverArgs),
    /// Explicitly record a human operator's acknowledgement of one damaged place in the erasure
    /// journal (with incident note and timestamp). The service never skips damage on its own.
    AcknowledgeJournalDamage(erasure::AcknowledgeJournalDamageArgs),
    /// Clear a persisted non-`Unreadable` `ReplayStop` (`TooShort` or `TwoLines`) on an open
    /// recovery and rewind its journal cursor so `recover` re-verifies the journal.
    ClearRecoveryStop(erasure::ClearRecoveryStopArgs),
    /// Confirm that holds for a waiting erasure restarted after a restore have been verified and
    /// restored so the request may proceed to sealing once its grace window ends.
    ConfirmHolds(erasure::ConfirmHoldsArgs),
}

#[derive(Subcommand, Debug)]
enum OwnerCommand {
    /// Grant the owner role to an active member of an organization that has no working owner.
    Give(OwnerGiveArgs),
}

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("who")
        .required(true)
        .multiple(false)
        .args(["person_id", "identifier"])
))]
struct OwnerGiveArgs {
    /// Organization UUID.
    #[arg(long)]
    tenant_id: Uuid,

    /// Person UUID of the active member to make an owner.
    #[arg(long)]
    person_id: Option<Uuid>,

    /// Verified email or phone number of the active member to make an owner.
    #[arg(long)]
    identifier: Option<String>,

    /// Grant ownership even when the organization already has an active permanent owner.
    #[arg(long)]
    force: bool,
}

#[derive(Args, Debug)]
struct BootstrapArgs {
    /// Optional explicit tenant UUID (generates a fresh UUIDv7 if omitted).
    #[arg(long)]
    tenant_id: Option<Uuid>,

    /// Human-readable tenant display name.
    #[arg(long)]
    tenant_name: String,

    /// Allow uninvited external OAuth/Telegram self-signup for this tenant (defaults to false).
    #[arg(long, default_value_t = false)]
    allow_external_self_signup: bool,

    /// Email or phone number the first owner signs in with. It counts as proved.
    #[arg(long)]
    admin_identifier: String,

    /// Path to a secret file containing the initial owner password (NEVER passed via CLI argument).
    #[arg(long)]
    admin_password_file: PathBuf,

    /// Require MFA enrollment for the initial owner account. `--require-mfa false` turns it off.
    #[arg(long, action = ArgAction::Set, default_value_t = true, num_args = 0..=1, default_missing_value = "true")]
    require_mfa: bool,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind", &self.bind)
            .field("service_name", &self.service_name)
            .field("deployment_realm", &self.deployment_realm)
            .field("residency", &self.residency)
            .field("deployment_slot", &self.deployment_slot)
            .field("release_digest", &self.release_digest)
            .field("issuer", &self.issuer)
            .field("public_base_url", &self.public_base_url)
            .field("audience", &self.audience)
            .field("access_token_cookie", &self.access_token_cookie)
            .field("keyring_file", &self.keyring_file)
            .field("providers_config_file", &self.providers_config_file)
            .field("sign_in_rules_file", &self.sign_in_rules_file)
            .field("trusted_network_count", &self.trusted_networks.len())
            .field(
                "trusted_computer_idle_days",
                &self.trusted_computer_idle_days,
            )
            .field("erasure_journal_file", &self.erasure_journal_file)
            .field("erasure_base_mark", &self.erasure_base_mark)
            .field("erasure_people", &self.erasure_people)
            .field("database", &self.database)
            .field("valkey_url", &"[REDACTED]")
            .field("valkey_prefix", &self.valkey_prefix)
            .field("pseudonym_salt_file", &self.pseudonym_salt_file)
            .field("rp_id", &self.rp_id)
            .field("rp_origin", &self.rp_origin)
            .field("trusted_proxy_count", &self.trusted_proxies.len())
            .field("otlp_enabled", &self.otlp_grpc_endpoint.is_some())
            .field("telemetry_perimeter_file", &self.telemetry_perimeter_file)
            .field("breach_file", &self.breach_file)
            .field("password_word_count", &self.password_words.len())
            .field("password_min_length", &self.password_min_length)
            .field("imported_passwords", &self.imported_passwords)
            .field("header_read_timeout_secs", &self.header_read_timeout_secs)
            .finish()
    }
}

/// Optional SOPS-rendered external providers & BFF signing keys configuration file schema.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProvidersConfigSchema {
    #[serde(default)]
    oauth_providers: Vec<OAuthProviderConfig>,
    /// Explicit opt-in to TLS 1.2 fallback for legacy external OIDC identity providers.
    /// Defaults to `false` (strict TLS 1.3 with `X25519MLKEM768` preferred).
    #[serde(default)]
    oauth_allow_legacy_tls12: bool,
    #[serde(default)]
    telegram_bots: Vec<TelegramBotFileEntry>,
    #[serde(default)]
    bff_signing_keys: Vec<BffKeyFileEntry>,
    #[serde(default)]
    sites: Vec<sites::SiteEntry>,
    #[serde(default)]
    mail: Option<mail::MailFileSchema>,
    #[serde(default)]
    sign_in_rules: Option<SignInRules>,
    #[serde(default)]
    trusted_networks: Vec<Network>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TelegramBotFileEntry {
    bot_id: String,
    bot_token: SecretString,
    /// Servers the bot lives on, `production` or `test`. It also chooses Telegram's public key.
    #[serde(default)]
    environment: TelegramEnvironment,
    #[serde(default = "default_telegram_max_age_secs")]
    max_age_secs: i64,
}

fn default_telegram_max_age_secs() -> i64 {
    300
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BffKeyFileEntry {
    key_id: String,
    secret_hex: SecretString,
}

struct LoadedProviders {
    oauth_providers: BTreeMap<String, OAuthProviderConfig>,
    oauth_allow_legacy_tls12: bool,
    telegram_bots: BTreeMap<String, TelegramBotConfig>,
    bff_signing_keys: Vec<BffSigningKey>,
    mail_sender: Option<ProjectMailSender>,
    /// Empty: the server has one site, its public address.
    sites: Vec<Site>,
    sign_in_rules: Option<SignInRules>,
    trusted_networks: Vec<Network>,
}

/// Upper bound for refresh idle and absolute TTLs (365 days) to prevent `chrono::Duration` /
/// `DateTime` overflow panics on oversized startup values.
const MAX_REFRESH_TTL_SECS: i64 = 365 * 86_400;
const MIN_PSEUDONYM_SALT_CHARS: usize = 16;
const MAX_SECRET_TEXT_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o0_100_000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o0_400_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_symlink_loop_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    const ELOOP: i32 = -1;

    ELOOP > 0 && err.raw_os_error() == Some(ELOOP)
}

/// Open a secret/key file without following symbolic links (`O_NOFOLLOW` on Unix) and validate
/// metadata directly on the opened file descriptor (`file.metadata()`): rejects symlinks,
/// non-regular files, world-writable (`0o002`), and group-writable (`0o020`) modes, while warning
/// on world-readable/executable modes (`0o007`).
pub(crate) fn open_secret_file(path: &Path, label: &str) -> Result<std::fs::File, String> {
    let sym_meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed reading {label} {}: {e}", path.display()))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read {label} {}: symbolic links are not allowed",
            path.display()
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(format!(
            "failed reading {label} {}: not a regular file",
            path.display()
        ));
    }

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
    }
    let file = options.open(path).map_err(|e| {
        #[cfg(unix)]
        if is_symlink_loop_error(&e) {
            return format!(
                "refusing to read {label} {}: symbolic links are not allowed",
                path.display()
            );
        }
        format!("failed reading {label} {}: {e}", path.display())
    })?;

    let meta = file
        .metadata()
        .map_err(|e| format!("failed reading {label} {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "failed reading {label} {}: not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o002 != 0 {
            return Err(format!(
                "refusing to read {label} {}: file is world-writable (mode {mode:04o}); restrict permissions to 0600 or 0400",
                path.display()
            ));
        }
        if mode & 0o020 != 0 {
            return Err(format!(
                "refusing to read {label} {}: file is group-writable (mode {mode:04o}); restrict permissions to 0600 or 0400",
                path.display()
            ));
        }
        if mode & 0o007 != 0 {
            tracing::warn!(
                name: "secret_file_permissions_wide",
                target: "oxi_auth.lifecycle",
                error_category = "config",
                "secret file has overly permissive mode {mode:04o}; restrict to 0600/0400 (or 0640/0440 for a service group)"
            );
        }
    }
    Ok(file)
}

/// Open a secret text file safely via [`open_secret_file`] and read directly from that file
/// descriptor without re-opening the path.
pub(crate) fn read_secret_file_to_string(path: &Path, label: &str) -> Result<String, String> {
    use std::io::Read;

    let file = open_secret_file(path, label)?;
    let mut text = String::new();
    let read_bytes = file
        .take(MAX_SECRET_TEXT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("failed reading {label} {}: {e}", path.display()))?;
    if (read_bytes as u64) > MAX_SECRET_TEXT_BYTES {
        return Err(format!(
            "refusing to read {label} {}: file exceeds maximum allowed size",
            path.display()
        ));
    }
    Ok(text)
}

/// Verify that a secret/key file is a regular non-symlink file with safe Unix permissions.
pub(crate) fn check_secret_file_permissions(path: &Path, label: &str) -> Result<(), String> {
    open_secret_file(path, label).map(|_| ())
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
        || trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Strictly validate an HTTPS URL flag (`--issuer`, `--public-base-url`, `--rp-origin`):
/// requires `https` outside loopback, rejects userinfo (`@`), query (`?`), fragment (`#`),
/// whitespace, control chars, backslashes, and port 0. Never echoes raw input in errors.
fn validate_https_url(flag: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.bytes().any(|b| !b.is_ascii_graphic() || b == b'\\')
    {
        return Err(format!("{flag}: invalid URL"));
    }
    if raw.contains('?') || raw.contains('#') {
        return Err(format!("{flag}: must not contain query or fragment"));
    }
    let uri = Uri::try_from(raw).map_err(|_| format!("{flag}: invalid URL"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| format!("{flag}: must include a host"))?;
    if authority.as_str().contains('@') {
        return Err(format!("{flag}: must not contain embedded credentials"));
    }
    if authority.host().is_empty() || authority.port_u16() == Some(0) {
        return Err(format!("{flag}: invalid host or port"));
    }
    let scheme = uri.scheme_str().unwrap_or("");
    let scheme_ok = scheme == "https" || (scheme == "http" && is_loopback_host(authority.host()));
    if !scheme_ok {
        return Err(format!(
            "{flag}: must use https (http is permitted only for loopback)"
        ));
    }
    Sites::single(raw).map_err(|_| format!("{flag}: invalid URL"))?;
    Ok(())
}

fn validate_otlp_endpoint(raw: &str) -> Result<(), String> {
    if raw.bytes().any(|b| !b.is_ascii_graphic() || b == b'\\')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err("--otlp-grpc-endpoint: invalid endpoint URL".to_owned());
    }
    let uri =
        Uri::try_from(raw).map_err(|_| "--otlp-grpc-endpoint: invalid endpoint URL".to_owned())?;
    let authority = uri
        .authority()
        .ok_or_else(|| "--otlp-grpc-endpoint: must include a host".to_owned())?;
    if authority.as_str().contains('@') {
        return Err("--otlp-grpc-endpoint: must not contain embedded credentials".to_owned());
    }
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err("--otlp-grpc-endpoint: scheme must be http or https".to_owned());
    }
    Ok(())
}

struct ValidatedStartup {
    deployment_realm: String,
    issuer: String,
    audience: String,
    residency_profile: ResidencyProfile,
    public_base_url: String,
    passkeys: PasskeyConfig,
    cross_site: CrossSiteProtection,
    header_read_timeout: std::time::Duration,
}

/// Fail-closed validation of all startup flags before touching databases or opening sockets.
/// Rejects out-of-range TTLs, timeouts, malformed URLs, embedded credentials, and empty identifiers.
fn validate_startup_config(cfg: &ServerConfig) -> Result<ValidatedStartup, String> {
    if cfg.service_name.trim().is_empty() {
        return Err("--service-name must not be empty".to_owned());
    }
    let raw_realm = cfg.deployment_realm.as_deref().ok_or_else(|| {
        "refusing to start without --deployment-realm (OXI_AUTH_DEPLOYMENT_REALM)".to_owned()
    })?;
    let deployment_realm = validate_deployment_realm(raw_realm)
        .map_err(|e| format!("--deployment-realm: {e}"))?
        .to_owned();
    let issuer = cfg
        .issuer
        .as_deref()
        .ok_or_else(|| "refusing to start without --issuer (OXI_AUTH_ISSUER)".to_owned())?;
    let audience = cfg
        .audience
        .as_deref()
        .ok_or_else(|| "refusing to start without --audience (OXI_AUTH_AUDIENCE)".to_owned())?;
    if audience.trim().is_empty() {
        return Err("--audience must not be empty".to_owned());
    }
    if cfg.valkey_prefix.is_empty()
        || !cfg
            .valkey_prefix
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b':')
    {
        return Err(
            "--valkey-prefix must be non-empty ASCII graphic characters without ':'".to_owned(),
        );
    }
    if let Some(url) = &cfg.valkey_url {
        let _ = ValkeyAttemptStore::new(url.expose_secret(), cfg.valkey_prefix.as_str())
            .map_err(|e| e.to_string())?;
    }
    if cfg.time_zone.trim().is_empty() {
        return Err("--time-zone must not be empty".to_owned());
    }
    if !(60..=3600).contains(&cfg.access_ttl_secs) {
        return Err("--access-ttl-secs must be between 60 and 3600 seconds".to_owned());
    }
    if !(300..=MAX_REFRESH_TTL_SECS).contains(&cfg.refresh_idle_ttl_secs) {
        return Err(format!(
            "--refresh-idle-ttl-secs must be between 300 and {MAX_REFRESH_TTL_SECS} seconds"
        ));
    }
    if !(3600..=MAX_REFRESH_TTL_SECS).contains(&cfg.refresh_absolute_ttl_secs) {
        return Err(format!(
            "--refresh-absolute-ttl-secs must be between 3600 and {MAX_REFRESH_TTL_SECS} seconds"
        ));
    }
    if cfg.refresh_idle_ttl_secs > cfg.refresh_absolute_ttl_secs {
        return Err("--refresh-idle-ttl-secs cannot exceed --refresh-absolute-ttl-secs".to_owned());
    }
    if !(http::MIN_HEADER_READ_TIMEOUT_SECS..=http::MAX_HEADER_READ_TIMEOUT_SECS)
        .contains(&cfg.header_read_timeout_secs)
    {
        return Err(format!(
            "--header-read-timeout-secs must be between {} and {} seconds",
            http::MIN_HEADER_READ_TIMEOUT_SECS,
            http::MAX_HEADER_READ_TIMEOUT_SECS
        ));
    }
    if let Some(min_len) = cfg.password_min_length
        && !(8..=64).contains(&min_len)
    {
        return Err(
            "OXI_AUTH_PASSWORD_MIN_LENGTH (--password-min-length) must be between 8 and 64"
                .to_owned(),
        );
    }
    if let Some(days) = cfg.trusted_computer_idle_days {
        let _ = trusted_computer_idle_duration(days).map_err(|_| {
            format!(
                "OXI_AUTH_TRUSTED_COMPUTER_IDLE_DAYS (--trusted-computer-idle-days) must be \
                 between 1 and {}",
                oxi_auth_core::sign_in::MAX_TRUSTED_COMPUTER_IDLE_DAYS
            )
        })?;
    }

    validate_https_url("--issuer", issuer)?;
    let public_base_url = match cfg.public_base_url.as_deref() {
        Some(raw) => {
            validate_https_url("--public-base-url", raw)?;
            raw.to_owned()
        }
        None => issuer.to_owned(),
    };
    let _ = Sites::single(&public_base_url).map_err(|e| e.to_string())?;
    let rp_origin = match cfg.rp_origin.as_deref() {
        Some(raw) => {
            validate_https_url("--rp-origin", raw)?;
            raw.to_owned()
        }
        None => public_base_url.clone(),
    };
    if let Some(endpoint) = cfg
        .otlp_grpc_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        validate_otlp_endpoint(endpoint.trim())?;
    }

    let residency_profile = parse_residency(&cfg.residency)?;
    let telemetry_cfg = build_telemetry_config(cfg, residency_profile)?;
    telemetry_cfg
        .validate()
        .map_err(|e| format!("invalid telemetry configuration: {e}"))?;

    let _ = Sites::single(&public_base_url).map_err(|e| e.to_string())?;
    let passkeys =
        PasskeyConfig::new(&cfg.rp_id, &rp_origin, &cfg.service_name).map_err(|e| e.to_string())?;
    let cross_site = CrossSiteProtection::new(&cfg.trusted_origins).map_err(|e| e.to_string())?;

    Ok(ValidatedStartup {
        deployment_realm,
        issuer: issuer.to_owned(),
        audience: audience.to_owned(),
        residency_profile,
        public_base_url,
        passkeys,
        cross_site,
        header_read_timeout: std::time::Duration::from_secs(cfg.header_read_timeout_secs),
    })
}

fn is_valid_bff_secret_hex(raw: &str) -> bool {
    raw.len() >= 64 && raw.len().is_multiple_of(2) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Canonical `(scheme, host, effective_port)` for a site origin so default ports (`:443` / `:80`)
/// and host/scheme casing collapse identically during duplicate detection.
fn canonical_site_origin(raw: &str) -> Option<(String, String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.ends_with('/') || trimmed.contains('#') {
        return None;
    }
    let uri = Uri::try_from(trimmed).ok()?;
    if uri.query().is_some() || uri.path() != "/" {
        return None;
    }
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let authority = uri.authority()?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return None;
    }
    let port = authority.port_u16().unwrap_or(default_port);
    if port == 0 {
        return None;
    }
    Some((scheme, authority.host().to_ascii_lowercase(), port))
}

fn load_providers_from_file(
    path: &Path,
    residency: ResidencyProfile,
) -> Result<LoadedProviders, String> {
    check_secret_file_permissions(path, "OXI_AUTH_PROVIDERS_FILE")?;
    let parsed: ProvidersConfigSchema = config_file::read(path)?;

    let mut oauth_providers = BTreeMap::new();
    for (index, mut prov) in parsed.oauth_providers.into_iter().enumerate() {
        let provider_id = prov.provider_id.trim().to_owned();
        if provider_id.is_empty() {
            return Err(format!(
                "oauth_providers[{index}].provider_id: must not be empty"
            ));
        }
        prov.provider_id = provider_id;
        PooledOAuthIdpClient::check_provider(&prov, Utc::now()).map_err(|e| match e {
            AuthError::InvalidConfig(field) => format!("oauth_providers[{index}].{field}"),
            other => format!("oauth_providers[{index}]: {other}"),
        })?;
        if oauth_providers.contains_key(&prov.provider_id) {
            return Err(format!(
                "oauth_providers[{index}].provider_id: listed twice"
            ));
        }
        oauth_providers.insert(prov.provider_id.clone(), prov);
    }

    let mut telegram_bots = BTreeMap::new();
    for (index, bot) in parsed.telegram_bots.into_iter().enumerate() {
        let place = format!("telegram_bots[{index}]");
        let bot_id = bot.bot_id.trim().to_owned();
        if bot_id.is_empty() {
            return Err(format!("{place}.bot_id: must not be empty"));
        }
        if bot.bot_token.expose_secret().trim().is_empty() {
            return Err(format!("{place}.bot_token: must not be empty"));
        }
        if !(30..=86_400).contains(&bot.max_age_secs) {
            return Err(format!(
                "{place}.max_age_secs: must be between 30 and 86400 seconds"
            ));
        }
        if telegram_bots.contains_key(&bot_id) {
            return Err(format!("{place}.bot_id: listed twice"));
        }
        let third_party_ed25519_pubkey = telegram_pinned_ed25519_key(bot.environment)
            .map_err(|e| format!("{place}.environment: {e}"))?;
        telegram_bots.insert(
            bot_id.clone(),
            TelegramBotConfig {
                bot_id,
                bot_token: bot.bot_token,
                environment: bot.environment,
                third_party_ed25519_pubkey,
                max_age_secs: bot.max_age_secs,
            },
        );
    }

    let mut seen_bff_ids = BTreeSet::new();
    let mut bff_signing_keys = Vec::with_capacity(parsed.bff_signing_keys.len());
    for (index, entry) in parsed.bff_signing_keys.into_iter().enumerate() {
        let place = format!("bff_signing_keys[{index}]");
        let key_id = entry.key_id.trim().to_owned();
        if key_id.is_empty() {
            return Err(format!("{place}.key_id: must not be empty"));
        }
        if !seen_bff_ids.insert(key_id.clone()) {
            return Err(format!("{place}.key_id: listed twice"));
        }
        if !is_valid_bff_secret_hex(entry.secret_hex.expose_secret()) {
            return Err(format!(
                "{place}.secret_hex: must be valid hex encoding at least 32 bytes"
            ));
        }
        bff_signing_keys.push(BffSigningKey {
            bff_id: key_id,
            secret: entry.secret_hex,
        });
    }

    let mut seen_site_origins = BTreeSet::new();
    let mut seen_site_hosts = BTreeSet::new();
    let mut sites = Vec::with_capacity(parsed.sites.len());
    for (index, entry) in parsed.sites.into_iter().enumerate() {
        if let Some(canonical_origin) = canonical_site_origin(entry.origin())
            && !seen_site_origins.insert(canonical_origin)
        {
            return Err(format!("sites[{index}].origin: listed twice"));
        }
        let site = entry.build().map_err(|e| format!("sites[{index}].{e}"))?;
        let host = site
            .origin()
            .split_once("://")
            .map_or("", |(_, authority)| authority)
            .to_ascii_lowercase();
        if !seen_site_hosts.insert(host) {
            return Err(format!("sites[{index}].origin: listed twice"));
        }
        sites.push(site);
    }

    let mail_sender = parsed
        .mail
        .map(|file| mail::build_sender(file, residency))
        .transpose()?;

    if let Some(rules) = &parsed.sign_in_rules {
        rules
            .validate()
            .map_err(|e| format!("sign_in_rules: {e}"))?;
    }

    Ok(LoadedProviders {
        oauth_providers,
        oauth_allow_legacy_tls12: parsed.oauth_allow_legacy_tls12,
        telegram_bots,
        bff_signing_keys,
        mail_sender,
        sites,
        sign_in_rules: parsed.sign_in_rules,
        trusted_networks: parsed.trusted_networks,
    })
}

fn load_sign_in_rules(
    file: Option<&Path>,
    from_providers: Option<SignInRules>,
) -> Result<SignInRules, String> {
    match (file, from_providers) {
        (Some(_), Some(_)) => Err(
            "sign_in_rules specified in both --sign-in-rules-file and --providers-config-file"
                .to_owned(),
        ),
        (Some(path), None) => {
            let rules: SignInRules = config_file::read(path)?;
            rules
                .validate()
                .map_err(|e| format!("sign_in_rules: {e}"))?;
            Ok(rules)
        }
        (None, Some(rules)) => {
            rules
                .validate()
                .map_err(|e| format!("sign_in_rules: {e}"))?;
            Ok(rules)
        }
        (None, None) => Ok(SignInRules::default()),
    }
}

fn parse_residency(raw: &str) -> Result<ResidencyProfile, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(ResidencyProfile::None),
        "gdpr" => Ok(ResidencyProfile::Gdpr),
        "kz-pd-strict" => Ok(ResidencyProfile::KzPdStrict),
        "ru-fz152-strict" => Ok(ResidencyProfile::RuFz152Strict),
        _ => Err(
            "unsupported residency profile; expected none|gdpr|kz-pd-strict|ru-fz152-strict"
                .to_owned(),
        ),
    }
}

const fn compliance_from_residency(profile: ResidencyProfile) -> ComplianceProfile {
    match profile {
        ResidencyProfile::None => ComplianceProfile::None,
        ResidencyProfile::Gdpr => ComplianceProfile::Gdpr,
        ResidencyProfile::KzPdStrict => ComplianceProfile::KzPdStrict,
        ResidencyProfile::RuFz152Strict => ComplianceProfile::RuFz152Strict,
    }
}

fn build_telemetry_config(
    cfg: &ServerConfig,
    residency_profile: ResidencyProfile,
) -> Result<TelemetryConfig, String> {
    let compliance = compliance_from_residency(residency_profile);
    let perimeter = match cfg.telemetry_perimeter_file.as_ref() {
        Some(path) => config_file::read(path)?,
        None => TelemetryPerimeter::LocalDefault,
    };

    let mut telemetry = TelemetryConfig::offline(&cfg.service_name, compliance, perimeter);
    telemetry.build = env!("CARGO_PKG_VERSION").to_owned();

    if let Some(raw_slot) = cfg
        .deployment_slot
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let slot = DeploymentSlot::parse(raw_slot).ok_or_else(|| {
            "unsupported deployment slot; expected blue|green|canary|primary|worker|local"
                .to_owned()
        })?;
        telemetry.slot = Some(slot);
    }

    if let Some(digest) = cfg
        .release_digest
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        telemetry.release_digest = Some(digest.trim().to_owned());
    }

    if let Some(endpoint) = cfg
        .otlp_grpc_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        telemetry.otlp = Some(OtlpConfig::new(endpoint.trim()));
        telemetry.enable_network = true;
    }

    Ok(telemetry)
}

/// Initialize structured zero-PII telemetry: compliance-scrubbed `ProjectingStderrLayer`,
/// `AllowlistProjection`, fail-closed perimeter checks, and optional async gRPC OTLP.
fn init_telemetry(
    cfg: &ServerConfig,
    residency_profile: ResidencyProfile,
) -> Result<TelemetryGuard, String> {
    let telemetry_cfg = build_telemetry_config(cfg, residency_profile)?;
    oxi_auth_axum::telemetry::init(&telemetry_cfg)
        .map_err(|e| format!("failed initializing telemetry: {e}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            tracing::error!(
                name: "server_failed",
                target: "oxi_auth.lifecycle",
                error_category = "config",
                "the server could not start or stopped with an error"
            );
            eprintln!("oxi-auth-server fatal error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_bootstrap(cfg: &ServerConfig, args: &BootstrapArgs) -> Result<(), String> {
    if args.tenant_name.trim().is_empty() {
        return Err("--tenant-name must not be empty".to_owned());
    }
    if args.tenant_id.is_some_and(|id| id.is_nil()) {
        return Err("--tenant-id must not be nil".to_owned());
    }
    let contact = Contact::parse(&args.admin_identifier, cfg.phone_country)
        .map_err(|e| format!("--admin-identifier: {e}"))?;
    let raw_pw = read_secret_file_to_string(&args.admin_password_file, "--admin-password-file")?;
    let password = SecretString::new(raw_pw.trim_end_matches(['\r', '\n']).to_owned());
    let enroll_ctx = PasswordEnrollmentContext {
        mfa_enforced: args.require_mfa,
        contextual_terms: vec![args.admin_identifier.as_str(), args.tenant_name.as_str()],
    };
    let admitted = breach_file::load_password_gate(cfg)?
        .admit(&password, &enroll_ctx)
        .await
        .map_err(|e| format!("initial admin password rejected: {e}"))?;

    let pg_store = cfg.database.connect(4).await?;

    let hasher = TokioPasswordHasher::default_owasp();
    let password_hash = hasher
        .hash_new_password(admitted)
        .await
        .map_err(|e| format!("Argon2id password hashing failed: {e}"))?;

    let now = Utc::now();
    let tenant_id = args.tenant_id.unwrap_or_else(Uuid::now_v7);
    let organization = NewOrganization {
        tenant_id,
        kind: "organization".to_owned(),
        name: args.tenant_name.clone(),
        allow_self_signup: args.allow_external_self_signup,
    };
    let person = NewPerson {
        contacts: vec![NewContact::imported(contact, now)],
        password_hash: Some(SecretString::new(password_hash)),
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id,
        requires_second_factor: args.require_mfa,
        role: Some(StartingRole::OwnerByServer),
    };

    // Execute organization and initial owner creation in ONE atomic identity transaction so a
    // failed repeat (e.g. duplicate admin contact without --tenant-id) never leaves an orphan org.
    let mut tx = pg_store
        .db()
        .identity_write()
        .await
        .map_err(|e| format!("failed opening bootstrap transaction: {e}"))?;
    oxi_auth_pg::store::create_organization(&mut tx, organization, now)
        .await
        .map_err(|e| format!("failed creating the organization: {e}"))?;
    let owner = oxi_auth_pg::store::create_member(&mut tx, person, membership, now)
        .await
        .map_err(|e| format!("failed creating the first owner: {e}"))?;
    tx.commit()
        .await
        .map_err(|e| format!("failed committing bootstrap: {e}"))?;

    pg_store.close().await;

    let summary = serde_json::json!({
        "bootstrapped": true,
        "tenant_id": tenant_id,
        "owner_person_id": owner.person_id,
        "requires_second_factor": owner.requires_second_factor,
        "allow_external_self_signup": args.allow_external_self_signup
    });
    println!("{summary}");
    Ok(())
}

/// Prints how many contacts were read and the numbers of the wrong ones, never an address.
async fn run_check_contacts(cfg: &ServerConfig) -> Result<(), String> {
    let pg_store = cfg.database.connect(2).await?;
    let report = pg_store.check_contact_keys().await;
    pg_store.close().await;
    let report = report.map_err(|e| format!("contacts cannot be read: {e}"))?;
    let wrong: Vec<_> = report
        .wrong
        .iter()
        .map(|(id, reason)| serde_json::json!({ "contact_id": id, "reason": reason.code() }))
        .collect();
    println!(
        "{}",
        serde_json::json!({ "checked": report.checked, "wrong": wrong })
    );
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "wrong lookup keys: {}. The owners of these contacts cannot sign in",
            wrong.len()
        ))
    }
}

async fn run_account(cfg: &ServerConfig, command: &account::AccountCommand) -> Result<(), String> {
    if let account::AccountCommand::ResetPassword {
        password_file: Some(path),
        ..
    } = command
    {
        check_secret_file_permissions(path, "--password-file")?;
    }
    let pg_store = cfg.database.connect(2).await?;
    let gate = || breach_file::load_password_gate(cfg);
    let outcome = if matches!(command, account::AccountCommand::ReopenSecondFactor { .. }) {
        match valkey_attempts(cfg, &pg_store).await? {
            Some(accelerated) => {
                account::run(
                    &pg_store,
                    Some(&accelerated),
                    gate,
                    cfg.phone_country,
                    command,
                )
                .await
            }
            None => {
                account::run(&pg_store, Some(&pg_store), gate, cfg.phone_country, command).await
            }
        }
    } else {
        account::run(
            &pg_store,
            None::<&PgAuthStore>,
            gate,
            cfg.phone_country,
            command,
        )
        .await
    };
    pg_store.close().await;
    outcome
}

fn read_salt(cfg: &ServerConfig) -> Result<SecretString, String> {
    let salt_path = cfg
        .pseudonym_salt_file
        .as_ref()
        .ok_or_else(|| "refusing to start without OXI_AUTH_PSEUDONYM_SALT_FILE".to_owned())?;
    let pseudonym_salt_raw = read_secret_file_to_string(salt_path, "OXI_AUTH_PSEUDONYM_SALT_FILE")?;
    let pseudonym_salt = SecretString::new(pseudonym_salt_raw.trim().to_owned());
    if pseudonym_salt.len() < MIN_PSEUDONYM_SALT_CHARS {
        return Err(format!(
            "OXI_AUTH_PSEUDONYM_SALT_FILE must contain at least {MIN_PSEUDONYM_SALT_CHARS} characters"
        ));
    }
    Ok(pseudonym_salt)
}

async fn run_import(cfg: &ServerConfig, args: &import::ImportArgs) -> Result<(), String> {
    let key = ImportKey::new(&read_salt(cfg)?).map_err(|e| e.to_string())?;
    let pg_store = cfg.database.connect(2).await?;
    let imported = import::import_people(&pg_store, key, cfg.phone_country, args).await;
    pg_store.close().await;
    imported
}

async fn run_revoke_key(cfg: &ServerConfig, args: &RevokeKeyArgs) -> Result<(), String> {
    let _ = validate_kid(args.kid.clone()).map_err(|e| format!("--kid: {e}"))?;
    let pg_store = cfg.database.connect(2).await?;
    let outcome = keys::revoke_key(&pg_store, args).await;
    pg_store.close().await;
    outcome
}

async fn run_owner_give(cfg: &ServerConfig, args: &OwnerGiveArgs) -> Result<(), String> {
    let pg_store = cfg.database.connect(2).await?;
    let person_id = match (args.person_id, args.identifier.as_deref()) {
        (Some(id), _) => id,
        (None, Some(identifier)) => {
            let contact = Contact::parse(identifier, cfg.phone_country)
                .map_err(|e| format!("--identifier: {e}"))?;
            let found = pg_store
                .find_member_by_contact(args.tenant_id, &contact)
                .await
                .map_err(|e| format!("failed looking up member: {e}"))?;
            match found {
                Some(member) => member.person_id,
                None => {
                    pg_store.close().await;
                    return Err("no member with this proved address in the organization".to_owned());
                }
            }
        }
        (None, None) => {
            pg_store.close().await;
            return Err("provide --person-id or --identifier".to_owned());
        }
    };
    let result = pg_store
        .give_ownership_by_server(args.tenant_id, person_id, args.force)
        .await;
    pg_store.close().await;
    let given = result.map_err(|e| match e {
        AuthError::Conflict(reason) => {
            format!("{reason}; repeat with --force to add another owner")
        }
        other => format!("failed granting ownership: {other}"),
    })?;
    let summary = serde_json::json!({
        "ownership_given": true,
        "tenant_id": given.tenant_id,
        "person_id": given.person_id,
        "membership_id": given.membership_id,
        "assignment_id": given.assignment_id,
    });
    println!("{summary}");
    Ok(())
}

async fn run_rewrap_secrets(cfg: &ServerConfig, args: &RewrapSecretsArgs) -> Result<(), String> {
    let raw_realm = cfg.deployment_realm.as_deref().ok_or_else(|| {
        "rewrap-secrets requires --deployment-realm (OXI_AUTH_DEPLOYMENT_REALM)".to_owned()
    })?;
    let deployment_realm =
        validate_deployment_realm(raw_realm).map_err(|e| format!("--deployment-realm: {e}"))?;
    let keyring_path = cfg.keyring_file.as_ref().ok_or_else(|| {
        "rewrap-secrets requires OXI_AUTH_KEYRING_FILE or --keyring-file".to_owned()
    })?;
    check_secret_file_permissions(keyring_path, "OXI_AUTH_KEYRING_FILE")?;
    let keys = KeyFile::open(keyring_path).map_err(String::from)?;
    let pg_store = cfg.database.connect(4).await?;
    let outcome = keys::rewrap_secrets(&pg_store, &keys, deployment_realm, args).await;
    pg_store.close().await;
    outcome
}

/// PostgreSQL counts attempts, behind Valkey when there is one.
async fn valkey_attempts(
    cfg: &ServerConfig,
    pg_store: &PgAuthStore,
) -> Result<Option<AcceleratedAttempts<PgAuthStore>>, String> {
    let Some(url) = &cfg.valkey_url else {
        return Ok(None);
    };
    let valkey = ValkeyAttemptStore::new(url.expose_secret(), cfg.valkey_prefix.as_str())
        .map_err(|e| e.to_string())?;
    AcceleratedAttempts::connect(valkey, pg_store.clone())
        .await
        .map(Some)
        .map_err(|e| e.to_string())
}

fn password_hasher(cfg: &ServerConfig) -> Result<TokioPasswordHasher, String> {
    let policy = Argon2Policy::owasp_default();
    let parallel = cfg.password_parallel.map_or_else(
        || password_pool::parallel_on_this_machine(policy),
        NonZeroUsize::get,
    );
    let max_wait = std::time::Duration::from_secs(cfg.password_max_wait_secs);
    TokioPasswordHasher::new(policy, parallel, max_wait).map_err(|e| e.to_string())
}

async fn run() -> Result<ExitCode, String> {
    install_aws_lc_provider().map_err(|e| format!("AWS-LC rustls provider setup failed: {e}"))?;

    let cfg = ServerConfig::parse();
    match cfg.command {
        Some(ServerCommand::Bootstrap(ref args)) => {
            run_bootstrap(&cfg, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::Migrate(ref args)) => {
            println!("{}", cfg.database.migrate(args).await?);
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::BreachFile(ref command)) => {
            breach_file::run(command).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::RevokeKey(ref args)) => {
            run_revoke_key(&cfg, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::RewrapSecrets(ref args)) => {
            run_rewrap_secrets(&cfg, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::Account(ref command)) => {
            run_account(&cfg, command).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::OperatorKey(ref command)) => {
            let pg_store = cfg.database.connect(2).await?;
            let outcome = operator_key::run(&pg_store, command).await;
            pg_store.close().await;
            println!("{}", outcome?);
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::CheckContacts) => {
            run_check_contacts(&cfg).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::Openapi) => {
            let json = serde_json::to_string_pretty(&oxi_auth_axum::openapi())
                .map_err(|e| format!("failed serializing OpenAPI document: {e}"))?;
            println!("{json}");
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::Doctor(ref args)) => return doctor::run(&cfg, args).await,
        Some(ServerCommand::Owner(OwnerCommand::Give(ref args))) => {
            run_owner_give(&cfg, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::ImportPeople(ref args)) => {
            run_import(&cfg, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::FinishImport) => {
            let pg_store = cfg.database.connect(2).await?;
            let finished = import::finish_import(&pg_store).await;
            pg_store.close().await;
            finished?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::Recover(ref args)) => {
            let residency_profile = parse_residency(&cfg.residency)?;
            let _telemetry_guard = init_telemetry(&cfg, residency_profile)?;
            erasure::run_recover(&cfg.database, cfg.erasure_journal_file.as_deref(), args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::AcknowledgeJournalDamage(ref args)) => {
            let residency_profile = parse_residency(&cfg.residency)?;
            let _telemetry_guard = init_telemetry(&cfg, residency_profile)?;
            erasure::run_acknowledge_damage(
                &cfg.database,
                cfg.erasure_journal_file.as_deref(),
                args,
            )
            .await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::ClearRecoveryStop(ref args)) => {
            let residency_profile = parse_residency(&cfg.residency)?;
            let _telemetry_guard = init_telemetry(&cfg, residency_profile)?;
            erasure::run_clear_recovery_stop(&cfg.database, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(ServerCommand::ConfirmHolds(ref args)) => {
            let residency_profile = parse_residency(&cfg.residency)?;
            let _telemetry_guard = init_telemetry(&cfg, residency_profile)?;
            erasure::run_confirm_holds(&cfg.database, args).await?;
            return Ok(ExitCode::SUCCESS);
        }
        None => {}
    }

    let validated = validate_startup_config(&cfg)?;
    let residency_profile = validated.residency_profile;
    let telemetry_guard = init_telemetry(&cfg, residency_profile)?;
    let password_gate = breach_file::load_password_gate(&cfg)?;

    let keyring_path = cfg.keyring_file.as_ref().ok_or_else(|| {
        "refusing to start without OXI_AUTH_KEYRING_FILE (multi-kid SOPS/tmpfs JSON keyring required)"
            .to_owned()
    })?;
    check_secret_file_permissions(keyring_path, "OXI_AUTH_KEYRING_FILE")?;
    let mut keys = KeyFile::open(keyring_path)?
        .enforce_browser_cookie_budget(cfg.access_token_cookie.is_some());

    let pseudonym_salt = read_salt(&cfg)?;

    let providers = match cfg.providers_config_file.as_ref() {
        Some(path) => load_providers_from_file(path, residency_profile)?,
        None => LoadedProviders {
            oauth_providers: BTreeMap::new(),
            oauth_allow_legacy_tls12: false,
            telegram_bots: BTreeMap::new(),
            bff_signing_keys: Vec::new(),
            mail_sender: None,
            sites: Vec::new(),
            sign_in_rules: None,
            trusted_networks: Vec::new(),
        },
    };
    let sign_in_rules =
        load_sign_in_rules(cfg.sign_in_rules_file.as_deref(), providers.sign_in_rules)?;
    let mut trusted_networks = cfg.trusted_networks.clone();
    trusted_networks.extend(providers.trusted_networks);

    let public_base_url = validated.public_base_url;
    let passkeys = validated.passkeys;
    let clock = AuthRouterState::system_clock();

    let sites = if providers.sites.is_empty() {
        Sites::single(&public_base_url)
    } else {
        Sites::new(providers.sites)
    }
    .map_err(|e| e.to_string())?;

    let mut password_hasher = password_hasher(&cfg)?;
    if cfg.imported_passwords {
        password_hasher = password_hasher
            .with_imported_passwords()
            .await
            .map_err(|e| format!("imported passwords cannot be checked: {e}"))?;
    }
    let mut pg_store = cfg.database.connect(20).await?;
    if let Some(days) = cfg.trusted_computer_idle_days {
        pg_store = pg_store
            .with_trusted_computer_idle_days(days)
            .map_err(|e| e.to_string())?;
    }
    let access_ttl = Duration::try_seconds(cfg.access_ttl_secs)
        .ok_or_else(|| "access_ttl_secs overflows Duration".to_owned())?;
    let refresh_idle_ttl = Duration::try_seconds(cfg.refresh_idle_ttl_secs)
        .ok_or_else(|| "refresh_idle_ttl_secs overflows Duration".to_owned())?;
    let refresh_absolute_ttl = Duration::try_seconds(cfg.refresh_absolute_ttl_secs)
        .ok_or_else(|| "refresh_absolute_ttl_secs overflows Duration".to_owned())?;
    let oauth_client = PooledOAuthIdpClient::with_tls(
        HttpTlsOptions::strict_tls13().with_legacy_tls12(providers.oauth_allow_legacy_tls12),
    )
    .map_err(|e| e.to_string())?;
    let mut builder = AuthRouterState::builder(AuthSetup {
        store: pg_store.clone(),
        providers: StandardProviders::new(&passkeys)
            .map_err(|e| e.to_string())?
            .with_hasher(password_hasher)
            .with_oauth_client(oauth_client),
        keys: keys.rings(),
        pseudonym_salt,
        password_gate,
        sites,
        public_base_url,
        title: cfg.service_name.clone(),
        session_cookie: "__Host-oxi_refresh".to_owned(),
        phone_country: cfg.phone_country,
    })
    .issuer(&validated.issuer)
    .audience(&validated.audience)
    .service_name(&cfg.service_name)
    .deployment_realm(&validated.deployment_realm)
    .clock(Arc::clone(&clock))
    .access_token_ttl(access_ttl)
    .session_length(refresh_idle_ttl, refresh_absolute_ttl)
    .trusted_proxies(cfg.trusted_proxies.clone())
    .people_rules(PeopleRules {
        new_device_letters: cfg.new_device_letters,
        tells_unknown_address: cfg.tell_unknown_address,
        shows_masked_email: false,
        addresses_by_employee_only: cfg.addresses_by_employee_only,
    })
    .cross_site(validated.cross_site)
    .oauth_providers(providers.oauth_providers)
    .telegram_bots(providers.telegram_bots)
    .bff_signing_keys(providers.bff_signing_keys)
    .sign_in_rules(sign_in_rules)
    .trusted_networks(trusted_networks);
    if let Some(cookie_name) = &cfg.access_token_cookie {
        builder = builder.access_token_cookie(cookie_name);
    }
    if let Some(attempts) = valkey_attempts(&cfg, &pg_store).await? {
        builder = builder.attempts(attempts);
    }
    if let Some(sender) = providers.mail_sender {
        builder = builder.mail_sender(sender);
    }

    let erasure_worker = if let Some(journal_path) = cfg.erasure_journal_file.as_deref() {
        let expected_mark = cfg.erasure_base_mark.ok_or_else(|| {
            "refusing to start with OXI_AUTH_ERASURE_JOURNAL_FILE without \
             OXI_AUTH_ERASURE_BASE_MARK (--erasure-base-mark)"
                .to_owned()
        })?;
        let people =
            erasure::people_code(cfg.erasure_people.as_deref(), cfg.database.schema_name())?;
        let journal = erasure::open_journal(journal_path, cfg.database.database_host()?).await?;
        let steps = module_erasure_steps(pg_store.db().clone())
            .map_err(|e| format!("erasure coverage check failed: {e}"))?;
        let eraser = Arc::new(
            Eraser::new(journal.clone(), steps)
                .map_err(|e| format!("failed constructing eraser: {e}"))?,
        );
        pg_store
            .register_steps(eraser.steps(), Utc::now())
            .await
            .map_err(|e| format!("failed registering erasure steps: {e}"))?;
        builder = builder
            .erasure_journal(journal)
            .erasure_base_mark(expected_mark);
        Some((
            eraser,
            ErasureWorkerConfig::new(people).with_expected_base_mark(expected_mark),
        ))
    } else {
        if let Some(mark) = cfg.erasure_base_mark {
            builder = builder.erasure_base_mark(mark);
        }
        None
    };

    let state = builder.build().map_err(|e| e.to_string())?;
    if let Some(policy) = state.cookie_budget_policy() {
        keys = keys.with_cookie_budget(policy.clone());
    }
    let deployment_realm = state.deployment_realm().to_owned();

    let courier = LetterCourier::from_delivery(state.letter_delivery())
        .in_time_zone(&cfg.time_zone)
        .map_err(|e| e.to_string())?;
    let door = cfg
        .operator_socket
        .as_ref()
        .map(|socket| OperatorDoor::new(socket, &state));
    let after_answer = state.background();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(cfg.bind)
        .await
        .map_err(|e| format!("failed binding {}: {e}", cfg.bind))?;

    // Register shutdown signals synchronously before `server_started` so an early SIGTERM is
    // handled gracefully rather than terminating abruptly, and notify all background loops together
    // when shutdown begins.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_watcher = spawn_shutdown_watcher(shutdown_tx.clone());

    // The database decides which key may sign, and it remembers revocations. This may retire
    // the previous key, so it comes after everything else that can stop the start.
    let follow_keys = keys
        .follow_until(
            pg_store.clone(),
            deployment_realm,
            clock,
            shutdown_rx.clone(),
        )
        .await?;
    let letters = tokio::spawn(courier.run(shutdown_rx.clone()));
    let background = {
        let store = pg_store.clone();
        let stop = shutdown_rx.clone();
        tokio::spawn(async move {
            // The standalone server has no project inside to tell.
            if let Some((eraser, worker_cfg)) = erasure_worker {
                store
                    .run_in_background_with_erasure(
                        &EventsNotNeeded,
                        &eraser,
                        worker_cfg,
                        wait_shutdown(stop),
                    )
                    .await;
            } else {
                store
                    .run_in_background(&EventsNotNeeded, wait_shutdown(stop))
                    .await;
            }
        })
    };

    tracing::info!(
        name: "server_started",
        target: "oxi_auth.lifecycle",
        service_alias = %cfg.service_name,
        "oxi-auth-server listening"
    );

    let (shut_door, door_shut) = tokio::sync::oneshot::channel::<()>();
    let door_handle = door.map(|door| {
        let app = app.clone();
        tokio::spawn(door.serve(app, async {
            let _ = door_shut.await;
        }))
    });

    let serve_result = http::serve_with_timeouts(
        listener,
        app,
        validated.header_read_timeout,
        wait_shutdown(shutdown_rx),
    )
    .await;

    // Ensure background loops stop even if `http::serve_with_timeouts` exited early on an error.
    let _ = shutdown_tx.send(true);
    signal_watcher.abort();
    let _ = signal_watcher.await;

    drop(shut_door);
    if let Some(door) = door_handle {
        let _ = door.await;
    }
    after_answer.finish().await;
    // A letter cut off here would go once more after the start of the next server.
    finish_task(letters, LETTERS_LAST_CALL).await;
    finish_task(follow_keys, BACKGROUND_LAST_CALL).await;
    finish_task(background, BACKGROUND_LAST_CALL).await;

    pg_store.close().await;
    drop(telemetry_guard);

    serve_result
        .map(|()| ExitCode::SUCCESS)
        .map_err(|e| format!("HTTP server error: {e}"))
}

const LETTERS_LAST_CALL: std::time::Duration = std::time::Duration::from_secs(15);
const BACKGROUND_LAST_CALL: std::time::Duration = std::time::Duration::from_secs(2);

async fn finish_task(mut handle: tokio::task::JoinHandle<()>, limit: std::time::Duration) {
    if tokio::time::timeout(limit, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

async fn wait_shutdown(mut stop: tokio::sync::watch::Receiver<bool>) {
    while !*stop.borrow() {
        if stop.changed().await.is_err() {
            break;
        }
    }
}

fn spawn_shutdown_watcher(
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> tokio::task::JoinHandle<()> {
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    tokio::spawn(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };

        #[cfg(unix)]
        let terminate = async {
            match sigterm.as_mut() {
                Some(signal) => {
                    let _ = signal.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {
                tracing::info!(name: "server_stopping", target: "oxi_auth.lifecycle", "received SIGINT; shutting down");
            }
            () = terminate => {
                tracing::info!(name: "server_stopping", target: "oxi_auth.lifecycle", "received SIGTERM; shutting down");
            }
        }
        let _ = shutdown_tx.send(true);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_auth_axum::telemetry::AllowlistProjection;

    #[test]
    fn server_config_redacts_secrets_and_parses_residency_profiles() {
        let cfg = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:SuperSecretDbPass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:SuperSecretSysPass@127.0.0.1:5432/auth",
            "--valkey-url",
            "rediss://default:SuperSecretValkeyPass@127.0.0.1:6379/0",
            "--pseudonym-salt-file",
            "/run/secrets/salt",
            "--residency",
            "kz-pd-strict",
        ])
        .unwrap();

        assert_eq!(
            parse_residency(&cfg.residency).unwrap(),
            ResidencyProfile::KzPdStrict
        );
        assert_eq!(
            parse_residency("ru-fz152-strict").unwrap(),
            ResidencyProfile::RuFz152Strict
        );
        assert!(parse_residency("invalid-profile").is_err());

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SuperSecretDbPass"));
        assert!(!dbg.contains("SuperSecretSysPass"));
        assert!(!dbg.contains("SuperSecretValkeyPass"));
        assert!(dbg.contains("[REDACTED]"));

        let mig_cfg = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "migrate",
            "--migrator-database-url",
            "postgres://migrator:SuperSecretMigPass@127.0.0.1:5432/auth",
        ])
        .unwrap();
        let mig_dbg = format!("{mig_cfg:?}");
        assert!(!mig_dbg.contains("SuperSecretMigPass"));
        assert!(mig_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn layer0_telemetry_enforces_compliance_perimeter_and_allowlist_projection() {
        // Offline telemetry validates cleanly under strict profiles with zero network activity.
        let cfg_offline = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--residency",
            "kz-pd-strict",
            "--deployment-slot",
            "blue",
            "--release-digest",
            "sha256:deadbeef1234",
        ])
        .unwrap();
        let residency = parse_residency(&cfg_offline.residency).unwrap();
        let tcfg = build_telemetry_config(&cfg_offline, residency).unwrap();
        let plan = tcfg.validate().unwrap();
        assert_eq!(plan.compliance, ComplianceProfile::KzPdStrict);
        assert!(!plan.network_enabled);

        // AllowlistProjection strips tokens, emails, IPs, and arbitrary PII while keeping safe fields!
        let projection: AllowlistProjection = tcfg.build_projection().unwrap();
        let projected = projection.project_json(&serde_json::json!({
            "service_alias": "oxi-auth",
            "route_template": "/v1/auth/login",
            "method": "POST",
            "status_class": "2xx",
            "latency_bucket": "lt_10ms",
            "authorization": "Bearer eyJhbGciOiJFZERTQSJ9.secret.sig",
            "email": "alice@example.com",
            "client_ip": "203.0.113.42",
            "person_id": "01950000-0000-7000-8000-000000000001"
        }));
        let fields = projected.to_field_map();
        assert_eq!(
            fields.get("service_alias").map(String::as_str),
            Some("oxi-auth")
        );
        assert_eq!(
            fields.get("route_template").map(String::as_str),
            Some("/v1/auth/login")
        );
        assert_eq!(fields.get("method").map(String::as_str), Some("POST"));
        assert_eq!(fields.get("status_class").map(String::as_str), Some("2xx"));
        assert_eq!(
            fields.get("latency_bucket").map(String::as_str),
            Some("lt_10ms")
        );
        assert!(!fields.contains_key("authorization"));
        assert!(!fields.contains_key("email"));
        assert!(!fields.contains_key("client_ip"));
        assert!(!fields.contains_key("person_id"));
        assert_eq!(projected.dropped_fields, 4);

        // Enabling OTLP under `kz-pd-strict` on default `LocalDefault` perimeter MUST fail closed!
        let cfg_forbidden_otlp = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--residency",
            "kz-pd-strict",
            "--otlp-grpc-endpoint",
            "https://otel.example.test:4317",
        ])
        .unwrap();
        let bad_tcfg =
            build_telemetry_config(&cfg_forbidden_otlp, ResidencyProfile::KzPdStrict).unwrap();
        assert!(
            bad_tcfg.validate().is_err(),
            "kz-pd-strict OTLP export on LocalDefault perimeter must fail closed"
        );
    }

    /// No character of it occurs in a message, so a single one that leaks is noticed.
    const SECRET: &str = include_str!("../../../tests/i18n/sentinel.txt");
    const SECRET_NUMBER: i64 = 770_077_007_700;

    /// P-256 scalar 0x2222… in the form of Apple's `.p8` files. It belongs to no account.
    const APPLE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIg==\n-----END PRIVATE KEY-----\n";

    /// Every field of the key file and of the providers file.
    fn complete_files() -> [(&'static str, serde_json::Value); 2] {
        let public = hex::encode([0x66; 32]).replacen("66", "58", 1);
        // A name belongs to one key, whatever the key signs.
        let bundle = |name: &str| {
            serde_json::json!({
                "alg": "EdDSA",
                "active_kid": format!("{name}1"),
                "active_seed_hex": "01".repeat(32),
                "staged_public_keys": [{ "kid": format!("{name}2"), "alg": "EdDSA", "public_x_hex": public }],
                "retired_public_keys": [{ "kid": format!("{name}3"), "alg": "EdDSA", "public_x_hex": public }]
            })
        };
        let keys = serde_json::json!({
            "access_jwt": bundle("access"),
            "id_jwt": bundle("id"),
            "sealing_keys": {
                "active_key_id": "s1",
                "active_key_hex": "02".repeat(32),
                "overlap_keys": [{ "key_id": "s2", "key_hex": "03".repeat(32) }]
            },
            "refresh_keys": {
                "active_key_id": "r1",
                "active_key_hex": "05".repeat(32),
                "overlap_keys": [{ "key_id": "r2", "key_hex": "06".repeat(32) }]
            }
        });
        let providers = serde_json::json!({
            "oauth_providers": [{
                "provider_id": "ext",
                "kind": "generic_oidc",
                "issuer": "https://idp.example",
                "authorization_endpoint": "https://idp.example/authorize",
                "token_endpoint": "https://idp.example/token",
                "jwks_uri": "https://idp.example/jwks",
                "userinfo_endpoint": "https://idp.example/me",
                "client_id": "client",
                "client_auth": { "method": "client_secret_basic", "secret": "secret" },
                "code_protection": "s256",
                "allowed_redirect_uris": ["https://app.example/cb"],
                "allowed_scopes": ["openid"],
                "allowed_id_token_algs": ["EdDSA"]
            }, {
                "provider_id": "apple",
                "kind": "apple",
                "issuer": "https://appleid.apple.com",
                "authorization_endpoint": "https://appleid.apple.com/auth/authorize",
                "token_endpoint": "https://appleid.apple.com/auth/token",
                "jwks_uri": "https://appleid.apple.com/auth/keys",
                "client_id": "com.example.web",
                "client_auth": {
                    "method": "apple_private_key",
                    "team_id": "TEAM123456",
                    "key_id": "APPLEKEY01",
                    "private_key_pem": APPLE_KEY
                },
                "code_protection": "oidc_nonce",
                "allowed_redirect_uris": ["https://app.example/cb"],
                "allowed_scopes": ["email"],
                "allowed_id_token_algs": ["RS256"]
            }],
            "telegram_bots": [{
                "bot_id": "1",
                "bot_token": "token",
                "environment": "production",
                "max_age_secs": 300
            }],
            "bff_signing_keys": [{ "key_id": "b1", "secret_hex": "04".repeat(32) }],
            "sites": [{
                "origin": "https://acme.example",
                "tenant_id": "01890a5d-ac96-774b-bcce-b302099a8057",
                "place_id": "01890a5d-ac96-774b-bcce-b302099a8058"
            }],
            "mail": mail::complete_section()
        });
        [("keys", keys), ("providers", providers)]
    }

    /// Place of every value in the document: JSON pointer and the name used in messages.
    fn places(value: &serde_json::Value, pointer: &str, name: &str) -> Vec<(String, String)> {
        let inner: Vec<(String, String, &serde_json::Value)> = match value {
            serde_json::Value::Object(fields) => fields
                .iter()
                .map(|(key, value)| {
                    let dot = if name.is_empty() { "" } else { "." };
                    (
                        format!("{pointer}/{key}"),
                        format!("{name}{dot}{key}"),
                        value,
                    )
                })
                .collect(),
            serde_json::Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(i, value)| (format!("{pointer}/{i}"), format!("{name}[{i}]"), value))
                .collect(),
            _ => Vec::new(),
        };
        let mut found = vec![(pointer.to_owned(), name.to_owned())];
        for (pointer, name, value) in inner {
            found.extend(places(value, &pointer, &name));
        }
        found
    }

    fn write_test_secret_file(path: &Path, content: &str) {
        std::fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn configuration_errors_name_the_place_and_never_the_value() {
        let path =
            std::env::temp_dir().join(format!("oxi-auth-config-{}.json", std::process::id()));
        let load = |file: &str, text: &str| -> Option<String> {
            write_test_secret_file(&path, text);
            let error = match file {
                "keys" => KeyFile::open(&path).err().map(String::from),
                _ => load_providers_from_file(&path, ResidencyProfile::None).err(),
            };
            if let Some(error) = &error {
                let leaked = error.chars().any(|c| SECRET.contains(c));
                assert!(
                    !leaked && !error.contains(&SECRET_NUMBER.to_string()),
                    "{error}"
                );
            }
            error
        };
        let wrong_values = [
            serde_json::json!(SECRET),
            serde_json::json!(SECRET_NUMBER),
            serde_json::json!([SECRET]),
            serde_json::json!({ SECRET: SECRET }),
        ];
        let mut refused = 0;
        for (file, complete) in complete_files() {
            assert_eq!(load(file, &complete.to_string()), None);
            for (pointer, name) in places(&complete, "", "") {
                let original = complete.pointer(&pointer).unwrap();
                for wrong in &wrong_values {
                    let mut document = complete.clone();
                    *document.pointer_mut(&pointer).unwrap() = wrong.clone();
                    let error = load(file, &format!("{document:#}"));
                    let same_type =
                        std::mem::discriminant(original) == std::mem::discriminant(wrong);
                    match error {
                        Some(error) => {
                            assert!(error.contains(&name), "{name}: {error}");
                            assert!(same_type || error.contains(" at line "), "{name}: {error}");
                            refused += 1;
                        }
                        None => assert!(same_type, "{name} accepts {wrong}"),
                    }
                }
                if original.is_object() {
                    let mut document = complete.clone();
                    document.pointer_mut(&pointer).unwrap()[SECRET] = serde_json::json!(SECRET);
                    let error = load(file, &format!("{document:#}")).unwrap();
                    assert!(
                        error.contains("unknown field at line ") && error.contains(&name),
                        "{name}: {error}"
                    );
                }
            }

            // Broken punctuation around secrets that are in their proper place.
            let mut document = complete.clone();
            for (pointer, name) in places(&complete, "", "") {
                let field = name.rsplit('.').next().unwrap();
                let secret = [
                    "_seed_hex",
                    "key_hex",
                    "secret_hex",
                    "token",
                    "api_key",
                    "secret",
                    "private_key_pem",
                ];
                if secret.iter().any(|end| field.ends_with(end)) && field != "public_x_hex" {
                    *document.pointer_mut(&pointer).unwrap() = serde_json::json!(SECRET);
                }
            }
            let text = format!("{document:#}");
            let lines: Vec<&str> = text.lines().collect();
            for broken in 0..lines.len() {
                let mut lines = lines.clone();
                let with_comma = format!("{},", lines[broken]);
                lines[broken] = &with_comma;
                let error = load(file, &lines.join("\n")).unwrap();
                assert!(error.contains(" at line "), "{error}");
                let cut = lines[..broken].join("\n");
                assert!(load(file, &cut).unwrap().contains(" at line "));
            }
        }

        // A key file written for an older version is refused, not read halfway.
        let [(_, mut old), _] = complete_files();
        old["paseto_v4_public"] = old["access_jwt"].clone();
        let error = load("keys", &format!("{old:#}")).unwrap();
        assert!(
            error.contains("unknown field at line ")
                && error.contains("does not know it, remove it"),
            "{error}"
        );
        assert!(refused > 150, "only {refused} wrong values were refused");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn server_does_not_start_with_an_unsafe_provider_registration() {
        let [_, (_, complete)] = complete_files();
        let path =
            std::env::temp_dir().join(format!("oxi-auth-refused-{}.json", std::process::id()));
        for (field, value, message) in [
            // GitHub issues no ID token, so there is no nonce to check.
            (
                "kind",
                "github",
                "code_protection: oidc_nonce needs a signed ID token",
            ),
            (
                "kind",
                "google",
                "client_auth.method: apple_private_key is only for Apple",
            ),
        ] {
            let mut document = complete.clone();
            document["oauth_providers"][1][field] = serde_json::json!(value);
            write_test_secret_file(&path, &document.to_string());
            let error = load_providers_from_file(&path, ResidencyProfile::None)
                .err()
                .unwrap();
            assert_eq!(error, format!("oauth_providers[1].{message}"));
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn bootstrap_can_skip_the_second_factor() {
        let require_mfa = |extra: &[&str]| {
            let base = [
                "oxi-auth-server",
                "--database-url",
                "postgres://runtime:pass@127.0.0.1:5432/auth",
                "bootstrap",
                "--tenant-name",
                "T",
                "--admin-identifier",
                "a@example.com",
                "--admin-password-file",
                "/run/secrets/admin",
            ];
            let cfg = ServerConfig::try_parse_from(base.iter().chain(extra)).unwrap();
            match cfg.command {
                Some(ServerCommand::Bootstrap(args)) => args.require_mfa,
                _ => panic!("bootstrap expected"),
            }
        };
        assert!(require_mfa(&[]));
        assert!(require_mfa(&["--require-mfa"]));
        assert!(require_mfa(&["--require-mfa", "true"]));
        assert!(!require_mfa(&["--require-mfa", "false"]));
    }

    #[test]
    fn openapi_subcommand_parses_without_database_or_secrets() {
        let cfg = ServerConfig::try_parse_from(["oxi-auth-server", "openapi"]).unwrap();
        assert!(matches!(cfg.command, Some(ServerCommand::Openapi)));
        let json = serde_json::to_string_pretty(&oxi_auth_axum::openapi()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["paths"].get("/v1/auth/login").is_some());
        assert!(parsed["paths"].get("/v1/auth/audit").is_some());
        assert!(parsed["paths"].get("/v1/auth/audit/export").is_some());
        assert!(parsed["paths"].get("/v1/auth/recovery/password").is_some());
        assert!(parsed["paths"].get("/v1/auth/contacts").is_some());
    }

    #[test]
    fn doctor_subcommand_parses_json_flag_without_database_or_secrets() {
        let plain = ServerConfig::try_parse_from(["oxi-auth-server", "doctor"]).unwrap();
        assert!(matches!(
            plain.command,
            Some(ServerCommand::Doctor(ref args)) if !args.json
        ));

        let json = ServerConfig::try_parse_from(["oxi-auth-server", "doctor", "--json"]).unwrap();
        assert!(matches!(
            json.command,
            Some(ServerCommand::Doctor(ref args)) if args.json
        ));
    }

    #[test]
    fn startup_config_rejects_invalid_flags_instead_of_silently_clamping() {
        let parse_and_validate = |extra: &[&str]| {
            let mut argv = vec!["oxi-auth-server"];
            if !extra.iter().any(|a| a.starts_with("--deployment-realm")) {
                argv.extend(["--deployment-realm", "test-realm"]);
            }
            if !extra.iter().any(|a| a.starts_with("--issuer")) {
                argv.extend(["--issuer", "https://auth.example.test"]);
            }
            if !extra.iter().any(|a| a.starts_with("--audience")) {
                argv.extend(["--audience", "https://api.example.test"]);
            }
            argv.extend(extra.iter().copied());
            let cfg = ServerConfig::try_parse_from(argv).map_err(|e| e.to_string())?;
            validate_startup_config(&cfg).map(|_| ())
        };

        // Missing required deployment_realm, issuer, or audience MUST fail closed.
        for (label, argv) in [
            ("missing all required", &["oxi-auth-server"][..]),
            (
                "missing issuer",
                &[
                    "oxi-auth-server",
                    "--deployment-realm",
                    "test-realm",
                    "--audience",
                    "https://api.example.test",
                ][..],
            ),
            (
                "missing audience",
                &[
                    "oxi-auth-server",
                    "--deployment-realm",
                    "test-realm",
                    "--issuer",
                    "https://auth.example.test",
                ][..],
            ),
            (
                "missing deployment_realm",
                &[
                    "oxi-auth-server",
                    "--issuer",
                    "https://auth.example.test",
                    "--audience",
                    "https://api.example.test",
                ][..],
            ),
        ] {
            let cfg = ServerConfig::try_parse_from(argv).unwrap();
            assert!(
                validate_startup_config(&cfg).is_err(),
                "{label} must fail closed at startup"
            );
        }

        // Explicit required identity flags with remaining defaults are valid.
        parse_and_validate(&[]).unwrap();

        // Out-of-range TTLs, inverted idle > absolute, out-of-range header timeout, invalid origins/residency/slots MUST fail.
        for (label, args) in [
            ("access_ttl zero", &["--access-ttl-secs", "0"][..]),
            ("access_ttl below 60", &["--access-ttl-secs", "59"][..]),
            ("access_ttl above 3600", &["--access-ttl-secs", "3601"][..]),
            ("access_ttl negative", &["--access-ttl-secs=-10"][..]),
            (
                "refresh_idle below 300",
                &["--refresh-idle-ttl-secs", "299"][..],
            ),
            (
                "refresh_absolute below 3600",
                &["--refresh-absolute-ttl-secs", "3599"][..],
            ),
            (
                "refresh_idle exceeds refresh_absolute",
                &[
                    "--refresh-idle-ttl-secs",
                    "7200",
                    "--refresh-absolute-ttl-secs",
                    "3600",
                ][..],
            ),
            (
                "refresh_idle exceeds 365 days",
                &[
                    "--refresh-idle-ttl-secs",
                    "31536001",
                    "--refresh-absolute-ttl-secs",
                    "31536001",
                ][..],
            ),
            (
                "refresh_absolute exceeds 365 days",
                &["--refresh-absolute-ttl-secs", "31536001"][..],
            ),
            (
                "refresh_absolute chrono overflow (1e15)",
                &["--refresh-absolute-ttl-secs", "1000000000000000"][..],
            ),
            (
                "refresh_absolute chrono overflow (i64::MAX)",
                &["--refresh-absolute-ttl-secs", "9223372036854775807"][..],
            ),
            (
                "header_read_timeout zero",
                &["--header-read-timeout-secs", "0"][..],
            ),
            (
                "header_read_timeout above 60",
                &["--header-read-timeout-secs", "61"][..],
            ),
            (
                "password_min_length below 8",
                &["--password-min-length", "7"][..],
            ),
            (
                "password_min_length above 64",
                &["--password-min-length", "65"][..],
            ),
            ("empty issuer", &["--issuer", "   "][..]),
            ("empty audience", &["--audience", ""][..]),
            ("empty deployment_realm", &["--deployment-realm", ""][..]),
            ("empty valkey_prefix", &["--valkey-prefix", ""][..]),
            ("empty time_zone", &["--time-zone", " "][..]),
            ("invalid residency", &["--residency", "bogus"][..]),
            (
                "invalid deployment_slot",
                &["--deployment-slot", "mars"][..],
            ),
            (
                "invalid trusted_origins wildcard",
                &["--trusted-origins", "https://*.example"][..],
            ),
            (
                "invalid public_base_url",
                &["--public-base-url", "not-a-url"][..],
            ),
            ("invalid rp_origin", &["--rp-origin", "not-an-origin"][..]),
        ] {
            assert!(
                parse_and_validate(args).is_err(),
                "{label} ({args:?}) must be rejected at startup"
            );
        }

        // Telegram bot max_age_secs out of bounds must be refused, not silently clamped.
        let [_, (_, complete)] = complete_files();
        let path =
            std::env::temp_dir().join(format!("oxi-telegram-bounds-{}.json", std::process::id()));
        for bad_age in [-10, 0, 29, 86_401, 999_999] {
            let mut document = complete.clone();
            document["telegram_bots"][0]["max_age_secs"] = serde_json::json!(bad_age);
            write_test_secret_file(&path, &document.to_string());
            let err = load_providers_from_file(&path, ResidencyProfile::None)
                .err()
                .unwrap_or_else(|| panic!("max_age_secs={bad_age} must be rejected"));
            assert_eq!(
                err, "telegram_bots[0].max_age_secs: must be between 30 and 86400 seconds",
                "unexpected error for {bad_age}"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn sign_in_rules_load_from_file_and_reject_unsafe_values() {
        let path = std::env::temp_dir().join(format!(
            "oxi-auth-sign-in-rules-{}.json",
            uuid::Uuid::now_v7()
        ));
        std::fs::write(
            &path,
            r#"{
                "ways": ["password", "email_code"],
                "addresses": ["email"],
                "email_code_counts": true,
                "remember_days": null,
                "confirmation_secs": 180,
                "trusted_place": "both"
            }"#,
        )
        .unwrap();
        let rules = load_sign_in_rules(Some(&path), None).unwrap();
        assert_eq!(
            rules.ways,
            vec![
                oxi_auth_core::sign_in::FirstStep::Password,
                oxi_auth_core::sign_in::FirstStep::EmailCode,
            ]
        );
        assert_eq!(
            rules.addresses,
            vec![oxi_auth_core::contact::ContactKind::Email]
        );
        assert_eq!(rules.remember_days, None);
        assert_eq!(rules.confirmation_secs, 180);
        assert_eq!(
            rules.trusted_place,
            oxi_auth_core::sign_in::TrustedPlaceRule::Both
        );

        // Specifying both file and providers section is rejected.
        assert!(load_sign_in_rules(Some(&path), Some(SignInRules::default())).is_err());

        // Invalid rules (empty ways) are rejected at startup.
        std::fs::write(&path, r#"{"ways": []}"#).unwrap();
        assert!(load_sign_in_rules(Some(&path), None).is_err());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn recover_and_acknowledge_journal_damage_cli_parse_cleanly() {
        use clap::CommandFactory;
        ServerConfig::command().debug_assert();

        let rec = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:pass@127.0.0.1:5432/auth",
            "--erasure-journal-file",
            "/run/secrets/erasure-journal.json",
            "recover",
            "--copy-made-at",
            "2026-12-22T20:00:00Z",
            "--rotate-base-mark",
        ])
        .unwrap();
        assert!(matches!(
            rec.command,
            Some(ServerCommand::Recover(ref args))
                if args.copy_made_at.as_deref() == Some("2026-12-22T20:00:00Z")
                    && args.rotate_base_mark
        ));

        let ack = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:pass@127.0.0.1:5432/auth",
            "--erasure-journal-file",
            "/run/secrets/erasure-journal.json",
            "acknowledge-journal-damage",
            "--place",
            "chain/00000000000000000005",
            "--note",
            "inc-2026-12-22",
        ])
        .unwrap();
        assert!(matches!(
            ack.command,
            Some(ServerCommand::AcknowledgeJournalDamage(ref args))
                if args.place == "chain/00000000000000000005" && args.note == "inc-2026-12-22"
        ));

        let clear = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:pass@127.0.0.1:5432/auth",
            "clear-recovery-stop",
            "--recovery-id",
            "01950000-0000-7000-8000-000000000001",
            "--note",
            "keys-restored",
        ])
        .unwrap();
        assert!(matches!(
            clear.command,
            Some(ServerCommand::ClearRecoveryStop(ref args))
                if args.note == "keys-restored"
        ));

        let confirm = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:pass@127.0.0.1:5432/auth",
            "confirm-holds",
            "--erasure-id",
            "01950000-0000-7000-8000-000000000002",
            "--recovery-id",
            "01950000-0000-7000-8000-000000000001",
        ])
        .unwrap();
        assert!(matches!(
            confirm.command,
            Some(ServerCommand::ConfirmHolds(_))
        ));
    }

    #[test]
    fn rewrap_secrets_subcommand_parses_options_and_global_keyring_file() {
        use clap::CommandFactory;
        ServerConfig::command().debug_assert();

        let cfg = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:pass@127.0.0.1:5432/auth",
            "rewrap-secrets",
            "--deployment-realm",
            "custom-realm",
            "--keyring-file",
            "/run/secrets/keys.json",
            "--batch-size",
            "250",
            "--max-batches",
            "4",
            "--check",
        ])
        .unwrap();
        assert_eq!(cfg.deployment_realm.as_deref(), Some("custom-realm"));
        assert_eq!(
            cfg.keyring_file.as_deref(),
            Some(Path::new("/run/secrets/keys.json"))
        );
        match cfg.command {
            Some(ServerCommand::RewrapSecrets(args)) => {
                assert_eq!(args.batch_size, 250);
                assert_eq!(args.max_batches, Some(4));
                assert!(args.check);
            }
            _ => panic!("rewrap-secrets expected"),
        }

        // Neither rewrap-secrets nor serve has an implicit realm.
        let default_cfg = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--database-url",
            "postgres://runtime:pass@127.0.0.1:5432/auth",
            "--identity-database-url",
            "postgres://system:pass@127.0.0.1:5432/auth",
            "rewrap-secrets",
            "--keyring-file",
            "/run/secrets/keys.json",
        ])
        .unwrap();
        assert_eq!(default_cfg.deployment_realm, None);
        assert!(default_cfg.issuer.is_none());
        assert!(default_cfg.audience.is_none());
        assert!(default_cfg.operator_socket.is_none());
    }

    #[test]
    fn providers_validation_checks_bff_hex_trim_dedup_canonical_sites_and_no_raw_echo() {
        let [_, (_, complete)] = complete_files();
        let path = std::env::temp_dir().join(format!(
            "oxi-auth-providers-test-{}.json",
            std::process::id()
        ));
        let write_strict = |doc: &serde_json::Value| {
            write_test_secret_file(&path, &doc.to_string());
        };

        // 1. BFF secret_hex must be valid even-length hex encoding at least 32 bytes (64 hex chars).
        for (label, bad_hex) in [
            ("short 31-byte hex", "ab".repeat(31)),
            ("odd-length 65-char hex", format!("{}a", "ab".repeat(32))),
            ("64 non-hex chars", "z".repeat(64)),
            ("64 chars with whitespace", format!(" {} ", "ab".repeat(31))),
        ] {
            let mut doc = complete.clone();
            doc["bff_signing_keys"][0]["secret_hex"] = serde_json::json!(bad_hex);
            write_strict(&doc);
            let err = load_providers_from_file(&path, ResidencyProfile::None)
                .err()
                .unwrap_or_else(|| panic!("{label} must be rejected"));
            assert!(
                err.contains("bff_signing_keys[0].secret_hex"),
                "{label}: {err}"
            );
            assert!(
                !err.contains(&bad_hex),
                "{label}: error must not echo secret_hex: {err}"
            );
        }

        // Valid 32-byte (64-char) uppercase/lowercase hex succeeds.
        let mut good_bff = complete.clone();
        good_bff["bff_signing_keys"][0]["secret_hex"] = serde_json::json!("aB".repeat(32));
        write_strict(&good_bff);
        assert!(load_providers_from_file(&path, ResidencyProfile::None).is_ok());

        // 2. Trim-based deduplication for provider_id, bot_id, and key_id.
        let mut dup_oauth = complete.clone();
        let first_oauth = dup_oauth["oauth_providers"][0].clone();
        let mut padded_oauth = first_oauth;
        padded_oauth["provider_id"] = serde_json::json!(" ext ");
        dup_oauth["oauth_providers"]
            .as_array_mut()
            .unwrap()
            .push(padded_oauth);
        write_strict(&dup_oauth);
        let err = load_providers_from_file(&path, ResidencyProfile::None)
            .err()
            .expect("trimmed duplicate provider_id must be rejected");
        assert!(err.contains("provider_id: listed twice"), "{err}");

        let mut empty_oauth = complete.clone();
        empty_oauth["oauth_providers"][0]["provider_id"] = serde_json::json!("   ");
        write_strict(&empty_oauth);
        let err = load_providers_from_file(&path, ResidencyProfile::None)
            .err()
            .expect("whitespace-only provider_id must be rejected");
        assert!(err.contains("provider_id"), "{err}");

        let mut dup_bot = complete.clone();
        let mut padded_bot = dup_bot["telegram_bots"][0].clone();
        padded_bot["bot_id"] = serde_json::json!(" 1 ");
        dup_bot["telegram_bots"]
            .as_array_mut()
            .unwrap()
            .push(padded_bot);
        write_strict(&dup_bot);
        let err = load_providers_from_file(&path, ResidencyProfile::None)
            .err()
            .expect("trimmed duplicate bot_id must be rejected");
        assert!(err.contains("bot_id: listed twice"), "{err}");

        let mut dup_bff = complete.clone();
        let mut padded_bff = dup_bff["bff_signing_keys"][0].clone();
        padded_bff["key_id"] = serde_json::json!(" b1 ");
        dup_bff["bff_signing_keys"]
            .as_array_mut()
            .unwrap()
            .push(padded_bff);
        write_strict(&dup_bff);
        let err = load_providers_from_file(&path, ResidencyProfile::None)
            .err()
            .expect("trimmed duplicate key_id must be rejected");
        assert!(err.contains("key_id: listed twice"), "{err}");

        // 3. Canonical site origin deduplication (scheme + host + effective port).
        for (label, second_origin) in [
            (
                "explicit default https port 443",
                "https://acme.example:443",
            ),
            ("mixed-case host", "https://ACME.Example"),
            (
                "mixed-case host with explicit default 443",
                "HTTPS://Acme.Example:443",
            ),
        ] {
            let mut dup_sites = complete.clone();
            dup_sites["sites"] = serde_json::json!([
                { "origin": "https://acme.example" },
                { "origin": second_origin }
            ]);
            write_strict(&dup_sites);
            let err = load_providers_from_file(&path, ResidencyProfile::None)
                .err()
                .unwrap_or_else(|| panic!("{label} must be rejected as duplicate"));
            assert!(
                err.contains("sites[1].origin: listed twice"),
                "{label}: {err}"
            );
        }

        // Distinct ports on the same host remain distinct sites.
        let mut distinct_ports = complete.clone();
        distinct_ports["sites"] = serde_json::json!([
            { "origin": "https://acme.example" },
            { "origin": "https://acme.example:8443" }
        ]);
        write_strict(&distinct_ports);
        assert!(load_providers_from_file(&path, ResidencyProfile::None).is_ok());

        // 4. `parse_residency` and `build_telemetry_config` never echo unknown raw values.
        let residency_err = parse_residency("SecretResidencySentinel991").unwrap_err();
        assert!(
            !residency_err.contains("SecretResidencySentinel991"),
            "parse_residency must not echo raw unknown value: {residency_err}"
        );
        let cfg_bad_slot = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--deployment-slot",
            "SecretSlotSentinel992",
        ])
        .unwrap();
        let slot_err = build_telemetry_config(&cfg_bad_slot, ResidencyProfile::Gdpr).unwrap_err();
        assert!(
            !slot_err.contains("SecretSlotSentinel992"),
            "build_telemetry_config must not echo raw deployment slot: {slot_err}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ClapArgSpec {
        env: Option<String>,
        default: Option<String>,
    }

    #[derive(Debug)]
    struct DocArgSpec {
        env_cell: String,
        default_cell: String,
    }

    fn clap_args(cmd: &clap::Command, include_globals: bool) -> BTreeMap<String, ClapArgSpec> {
        let mut out = BTreeMap::new();
        for arg in cmd.get_arguments() {
            if matches!(arg.get_id().as_str(), "help" | "version") {
                continue;
            }
            if !include_globals && arg.is_global_set() {
                continue;
            }
            let long = arg
                .get_long()
                .unwrap_or_else(|| panic!("CLI arg `{}` must define --long", arg.get_id()));
            let flag = format!("--{long}");
            let env = arg.get_env().map(|v| v.to_string_lossy().into_owned());
            let defaults: Vec<String> = arg
                .get_default_values()
                .iter()
                .map(|v| v.to_string_lossy().into_owned())
                .collect();
            let default = if !defaults.is_empty() {
                Some(defaults.join(","))
            } else if matches!(arg.get_action(), ArgAction::SetTrue) {
                Some("false".to_owned())
            } else if matches!(arg.get_action(), ArgAction::SetFalse) {
                Some("true".to_owned())
            } else {
                None
            };
            let prev = out.insert(flag.clone(), ClapArgSpec { env, default });
            assert!(prev.is_none(), "duplicate clap flag {flag}");
        }
        out
    }

    fn clap_subcommands(cmd: &clap::Command) -> BTreeMap<String, BTreeSet<String>> {
        let mut out = BTreeMap::new();
        for sub in cmd.get_subcommands() {
            let name = sub.get_name();
            if name == "help" {
                continue;
            }
            let children: BTreeSet<String> = sub
                .get_subcommands()
                .map(clap::Command::get_name)
                .filter(|child| *child != "help")
                .map(ToOwned::to_owned)
                .collect();
            let prev = out.insert(name.to_owned(), children);
            assert!(prev.is_none(), "duplicate clap subcommand {name}");
        }
        out
    }

    fn parse_markdown_row(line: &str) -> Option<Vec<&str>> {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
            return None;
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut cols = Vec::new();
        let mut start = 0usize;
        let bytes = inner.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'|' && (i == 0 || bytes[i - 1] != b'\\') {
                cols.push(inner[start..i].trim());
                start = i + 1;
            }
            i += 1;
        }
        cols.push(inner[start..].trim());
        Some(cols)
    }

    fn is_separator_row(cols: &[&str]) -> bool {
        cols.iter()
            .all(|cell| !cell.is_empty() && cell.bytes().all(|b| matches!(b, b'-' | b':' | b' ')))
    }

    fn strip_single_backticks(cell: &str) -> Option<&str> {
        let inner = cell.strip_prefix('`')?.strip_suffix('`')?;
        (!inner.contains('`')).then_some(inner)
    }

    fn leading_backtick_token(cell: &str) -> Option<&str> {
        let rest = cell.strip_prefix('`')?;
        rest.split_once('`').map(|(token, _)| token)
    }

    fn extract_env_vars(doc: &str) -> BTreeSet<String> {
        let mut vars = BTreeSet::new();
        let bytes = doc.as_bytes();
        let prefix = b"OXI_AUTH_";
        let mut i = 0usize;
        while i + prefix.len() <= bytes.len() {
            if &bytes[i..i + prefix.len()] == prefix {
                let start = i;
                i += prefix.len();
                while i < bytes.len()
                    && (bytes[i].is_ascii_uppercase()
                        || bytes[i].is_ascii_digit()
                        || bytes[i] == b'_')
                {
                    i += 1;
                }
                vars.insert(doc[start..i].to_owned());
            } else {
                i += 1;
            }
        }
        vars
    }

    fn compare_flag_table(
        table_name: &str,
        expected: &BTreeMap<String, ClapArgSpec>,
        documented: &BTreeMap<String, DocArgSpec>,
    ) -> Result<(), String> {
        let expected_keys: BTreeSet<&String> = expected.keys().collect();
        let doc_keys: BTreeSet<&String> = documented.keys().collect();
        if expected_keys != doc_keys {
            let missing: Vec<&&String> = expected_keys.difference(&doc_keys).collect();
            let extra: Vec<&&String> = doc_keys.difference(&expected_keys).collect();
            return Err(format!(
                "{table_name} flags mismatch: missing from docs/operations.md={missing:?}, \
                 unknown in docs/operations.md={extra:?}"
            ));
        }

        for (flag, clap_spec) in expected {
            let doc_spec = &documented[flag];
            match &clap_spec.env {
                Some(env_name) => {
                    let expected_cell = format!("`{env_name}`");
                    if doc_spec.env_cell != expected_cell {
                        return Err(format!(
                            "{table_name} {flag}: env cell `{}` does not match clap `{expected_cell}`",
                            doc_spec.env_cell
                        ));
                    }
                }
                None => {
                    if doc_spec.env_cell != "нет" {
                        return Err(format!(
                            "{table_name} {flag}: env cell `{}` must be `нет` because clap has no env var",
                            doc_spec.env_cell
                        ));
                    }
                }
            }

            match &clap_spec.default {
                Some(expected_default) => {
                    let Some(doc_default) = leading_backtick_token(&doc_spec.default_cell) else {
                        return Err(format!(
                            "{table_name} {flag}: default cell `{}` must start with backticked clap default `{expected_default}`",
                            doc_spec.default_cell
                        ));
                    };
                    if doc_default != expected_default {
                        return Err(format!(
                            "{table_name} {flag}: documented default `{doc_default}` differs from clap default `{expected_default}`"
                        ));
                    }
                }
                None => {
                    if let Some(unexpected) = leading_backtick_token(&doc_spec.default_cell) {
                        return Err(format!(
                            "{table_name} {flag}: default cell `{}` starts with literal `{unexpected}` but clap has no default",
                            doc_spec.default_cell
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn verify_operations_doc_against_clap(doc: &str) -> Result<(), String> {
        if doc.contains('\u{2014}') || doc.contains('\u{2013}') {
            return Err("docs/operations.md must not contain em-dashes or en-dashes".to_owned());
        }

        use clap::CommandFactory;
        let root = ServerConfig::command();
        root.clone().debug_assert();

        let expected_root_flags = clap_args(&root, true);
        let migrate_cmd = root
            .find_subcommand("migrate")
            .ok_or("clap is missing `migrate` subcommand")?;
        let expected_migrate_flags = clap_args(migrate_cmd, false);
        let import_cmd = root
            .find_subcommand("import-people")
            .ok_or("clap is missing `import-people` subcommand")?;
        let expected_import_flags = clap_args(import_cmd, false);
        let rollback_cmd = import_cmd
            .find_subcommand("rollback")
            .ok_or("clap is missing `import-people rollback` subcommand")?;
        let expected_rollback_flags = clap_args(rollback_cmd, false);
        let expected_subcommands = clap_subcommands(&root);

        #[derive(Clone, Copy)]
        enum TableKind {
            RootFlags,
            MigrateFlags,
            ImportFlags,
            ImportRollbackFlags,
            Subcommands,
            Other,
        }

        let mut doc_root_flags: BTreeMap<String, DocArgSpec> = BTreeMap::new();
        let mut doc_migrate_flags: BTreeMap<String, DocArgSpec> = BTreeMap::new();
        let mut doc_import_flags: BTreeMap<String, DocArgSpec> = BTreeMap::new();
        let mut doc_rollback_flags: BTreeMap<String, DocArgSpec> = BTreeMap::new();
        let mut doc_subcommands: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut in_fence = false;
        let mut current = TableKind::Other;

        for (idx, line) in doc.lines().enumerate() {
            let lineno = idx + 1;
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                current = TableKind::Other;
                continue;
            }
            if in_fence {
                continue;
            }
            let Some(cols) = parse_markdown_row(line) else {
                current = TableKind::Other;
                continue;
            };
            if is_separator_row(&cols) {
                continue;
            }
            if cols.len() >= 4
                && cols[0] == "Флаг CLI"
                && cols[1] == "Переменная окружения"
                && cols[2] == "По умолчанию"
            {
                current = TableKind::RootFlags;
                continue;
            }
            if cols.len() >= 4
                && cols[0] == "Флаг CLI (`migrate`)"
                && cols[1] == "Переменная окружения"
                && cols[2] == "По умолчанию"
            {
                current = TableKind::MigrateFlags;
                continue;
            }
            if cols.len() >= 4
                && cols[0] == "Флаг CLI (`import-people`)"
                && cols[1] == "Переменная окружения"
                && cols[2] == "По умолчанию"
            {
                current = TableKind::ImportFlags;
                continue;
            }
            if cols.len() >= 4
                && cols[0] == "Флаг CLI (`import-people rollback`)"
                && cols[1] == "Переменная окружения"
                && cols[2] == "По умолчанию"
            {
                current = TableKind::ImportRollbackFlags;
                continue;
            }
            if cols.len() >= 2 && cols[0] == "Подкоманда" && cols[1] == "Назначение"
            {
                current = TableKind::Subcommands;
                continue;
            }

            match current {
                TableKind::RootFlags
                | TableKind::MigrateFlags
                | TableKind::ImportFlags
                | TableKind::ImportRollbackFlags => {
                    if cols.len() < 4 {
                        return Err(format!("line {lineno}: expected 4 columns in flag table"));
                    }
                    let flag = strip_single_backticks(cols[0]).ok_or_else(|| {
                        format!(
                            "line {lineno}: flag cell `{}` must contain a single backticked `--flag`",
                            cols[0]
                        )
                    })?;
                    if !flag.starts_with("--") {
                        return Err(format!("line {lineno}: expected `--flag`, found `{flag}`"));
                    }
                    let target = match current {
                        TableKind::RootFlags => &mut doc_root_flags,
                        TableKind::MigrateFlags => &mut doc_migrate_flags,
                        TableKind::ImportFlags => &mut doc_import_flags,
                        TableKind::ImportRollbackFlags => &mut doc_rollback_flags,
                        TableKind::Subcommands | TableKind::Other => continue,
                    };
                    if target
                        .insert(
                            flag.to_owned(),
                            DocArgSpec {
                                env_cell: cols[1].to_owned(),
                                default_cell: cols[2].to_owned(),
                            },
                        )
                        .is_some()
                    {
                        return Err(format!(
                            "line {lineno}: duplicate flag `{flag}` in docs/operations.md"
                        ));
                    }
                }
                TableKind::Subcommands => {
                    let cell = strip_single_backticks(cols[0]).ok_or_else(|| {
                        format!(
                            "line {lineno}: subcommand cell `{}` must be a single backticked span",
                            cols[0]
                        )
                    })?;
                    let normalized = cell.replace("\\|", "|");
                    let mut parts = normalized.split_whitespace();
                    let name = parts
                        .next()
                        .ok_or_else(|| format!("line {lineno}: empty subcommand cell"))?;
                    let rest = parts.collect::<Vec<_>>().join(" ");
                    let mut children = BTreeSet::new();
                    if !rest.is_empty() {
                        for child in rest.split('|') {
                            let child = child.trim();
                            if child.is_empty() {
                                return Err(format!(
                                    "line {lineno}: empty nested subcommand in `{cell}`"
                                ));
                            }
                            if !children.insert(child.to_owned()) {
                                return Err(format!(
                                    "line {lineno}: duplicate nested subcommand `{child}` under `{name}`"
                                ));
                            }
                        }
                    }
                    if doc_subcommands.insert(name.to_owned(), children).is_some() {
                        return Err(format!(
                            "line {lineno}: duplicate subcommand `{name}` in docs/operations.md"
                        ));
                    }
                }
                TableKind::Other => {}
            }
        }

        compare_flag_table("ServerConfig", &expected_root_flags, &doc_root_flags)?;
        compare_flag_table("migrate", &expected_migrate_flags, &doc_migrate_flags)?;
        compare_flag_table("import-people", &expected_import_flags, &doc_import_flags)?;
        compare_flag_table(
            "import-people rollback",
            &expected_rollback_flags,
            &doc_rollback_flags,
        )?;

        if doc_subcommands != expected_subcommands {
            return Err(format!(
                "subcommands table in docs/operations.md does not match clap:\n\
                 documented={doc_subcommands:?}\nclap={expected_subcommands:?}"
            ));
        }

        let mut all_clap_envs: BTreeSet<String> = expected_root_flags
            .values()
            .chain(expected_migrate_flags.values())
            .filter_map(|spec| spec.env.clone())
            .collect();
        for sub in root.get_subcommands() {
            for spec in clap_args(sub, false).values() {
                if let Some(env) = &spec.env {
                    all_clap_envs.insert(env.clone());
                }
            }
        }
        let doc_envs = extract_env_vars(doc);
        let unknown_envs: Vec<&String> = doc_envs.difference(&all_clap_envs).collect();
        if !unknown_envs.is_empty() {
            return Err(format!(
                "docs/operations.md references unknown OXI_AUTH_* env var(s): {unknown_envs:?}"
            ));
        }
        let missing_envs: Vec<&String> = all_clap_envs.difference(&doc_envs).collect();
        if !missing_envs.is_empty() {
            return Err(format!(
                "docs/operations.md omits clap OXI_AUTH_* env var(s): {missing_envs:?}"
            ));
        }

        Ok(())
    }

    #[test]
    fn operations_doc_matches_clap_flags_env_defaults_and_subcommands() {
        let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/operations.md");
        let doc = std::fs::read_to_string(&doc_path).unwrap();
        if let Err(err) = verify_operations_doc_against_clap(&doc) {
            panic!("{err}");
        }
    }

    #[test]
    fn operations_doc_parity_validator_rejects_drifted_defaults_flags_and_subcommands() {
        let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/operations.md");
        let doc = std::fs::read_to_string(&doc_path).unwrap();

        // 1. Drifted default value (`10` -> `5` on --password-max-wait-secs).
        let drifted_default = doc.replacen(
            "| `--password-max-wait-secs` | `OXI_AUTH_PASSWORD_MAX_WAIT_SECS` | `10` |",
            "| `--password-max-wait-secs` | `OXI_AUTH_PASSWORD_MAX_WAIT_SECS` | `5` |",
            1,
        );
        assert_ne!(drifted_default, doc);
        let err = verify_operations_doc_against_clap(&drifted_default)
            .expect_err("drifted default must fail");
        assert!(err.contains("--password-max-wait-secs"), "{err}");

        // 2. Missing flag (--sign-in-rules-file).
        let missing_flag: String = doc
            .lines()
            .filter(|line| !line.starts_with("| `--sign-in-rules-file` |"))
            .collect::<Vec<_>>()
            .join("\n");
        let err =
            verify_operations_doc_against_clap(&missing_flag).expect_err("missing flag must fail");
        assert!(err.contains("--sign-in-rules-file"), "{err}");

        // 3. Unknown phantom flag.
        let extra_flag = doc.replacen(
            "| `--bind` | `OXI_AUTH_BIND` | `127.0.0.1:8085` |",
            "| `--nonexistent-flag` | нет | нет | ghost |\n| `--bind` | `OXI_AUTH_BIND` | `127.0.0.1:8085` |",
            1,
        );
        let err =
            verify_operations_doc_against_clap(&extra_flag).expect_err("phantom flag must fail");
        assert!(err.contains("--nonexistent-flag"), "{err}");

        // 4. Missing subcommand (owner give).
        let missing_sub: String = doc
            .lines()
            .filter(|line| !line.starts_with("| `owner give` |"))
            .collect::<Vec<_>>()
            .join("\n");
        let err = verify_operations_doc_against_clap(&missing_sub)
            .expect_err("missing subcommand must fail");
        assert!(err.contains("owner"), "{err}");

        // 5. Unknown OXI_AUTH_* env var in prose.
        let phantom_env = format!("{doc}\nMention of `OXI_AUTH_PHANTOM_VAR`.\n");
        let err = verify_operations_doc_against_clap(&phantom_env)
            .expect_err("phantom env var must fail");
        assert!(err.contains("OXI_AUTH_PHANTOM_VAR"), "{err}");
    }

    #[test]
    fn trusted_computer_idle_days_startup_validation_enforces_bounds() {
        let ok_none = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--deployment-realm",
            "test-realm",
            "--issuer",
            "https://auth.example.test",
            "--audience",
            "api",
        ])
        .unwrap();
        assert_eq!(ok_none.trusted_computer_idle_days, None);
        assert!(validate_startup_config(&ok_none).is_ok());

        let ok_365 = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--deployment-realm",
            "test-realm",
            "--issuer",
            "https://auth.example.test",
            "--audience",
            "api",
            "--trusted-computer-idle-days",
            "365",
        ])
        .unwrap();
        assert_eq!(ok_365.trusted_computer_idle_days, Some(365));
        assert!(validate_startup_config(&ok_365).is_ok());

        for bad in ["0", "3651"] {
            let cfg = ServerConfig::try_parse_from([
                "oxi-auth-server",
                "--deployment-realm",
                "test-realm",
                "--issuer",
                "https://auth.example.test",
                "--audience",
                "api",
                "--trusted-computer-idle-days",
                bad,
            ])
            .unwrap();
            let err = validate_startup_config(&cfg)
                .err()
                .unwrap_or_else(|| panic!("expected rejection for {bad}"));
            assert!(err.contains("OXI_AUTH_TRUSTED_COMPUTER_IDLE_DAYS"), "{err}");
        }
    }
}
