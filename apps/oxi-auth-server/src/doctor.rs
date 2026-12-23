//! `oxi-auth-server doctor [--json]`: structured preflight diagnostics for operators and agents.
//!
//! Runs the same [`oxi_auth_axum::AuthBuilder::preflight`] checks as embedded hosts, plus standalone server file
//! permission checks (`0600` key/secret files, `OperatorDoor` directory and `0660` socket),
//! explicit `verify_erasure_coverage`, and read-only signing-key consistency against PostgreSQL.
//! Never mutates the database and never prints secrets, keys, passwords, or personal data.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use chrono::{Duration, Utc};
use clap::Args;
use oxi_auth_axum::{
    AccessTokenCookie, AuthRouterState, AuthSetup, PreflightCheck, PreflightReport,
    PreflightStatus, Sites,
};
use oxi_auth_core::keys::{KeyDomain, KeyState, SigningAlgorithm};
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::{
    ErasureStore, FactorStore, KeyMetadataStore, SessionStore, format_unreadable_sealing_keys,
    verify_sealed_totp_samples,
};
use oxi_auth_core::preflight::{
    CookieAttributes, CookieBudgetPolicy, DEFAULT_CLIENT_ID_BYTES, MAX_WORST_CASE_CLIENT_ID_BYTES,
    check_cookie_budget_with_policy, check_header_token_budget_with_policy,
    check_signing_key_rings, worst_case_amr_for_server,
};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::secret::{SecretString, format_missing_sealing_keys, validate_deployment_realm};
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::{KeyFile, StandardProviders};

use crate::{
    LoadedProviders, MIN_PSEUDONYM_SALT_CHARS, ServerConfig, breach_file, load_providers_from_file,
    load_sign_in_rules, parse_residency, password_hasher, read_secret_file_to_string,
    validate_startup_config,
};

const SESSION_COOKIE_NAME: &str = "__Host-oxi_refresh";

/// Options of `oxi-auth-server doctor`.
#[derive(Args, Debug)]
pub(crate) struct DoctorArgs {
    /// Print the diagnostic report as machine-readable JSON to stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) async fn run(cfg: &ServerConfig, args: &DoctorArgs) -> Result<ExitCode, String> {
    let report = collect_report(cfg).await;
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed serializing doctor report: {e}"))?;
        println!("{json}");
    } else {
        print_table(&report);
    }
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

async fn collect_report(cfg: &ServerConfig) -> PreflightReport {
    let mut report = PreflightReport::new();

    // 1. Static startup configuration (flags, URLs, TTLs, residency, telemetry).
    let validated = match validate_startup_config(cfg) {
        Ok(validated) => {
            report.push(PreflightCheck::pass(
                "startup_config",
                "startup_config_valid",
            ));
            Some(validated)
        }
        Err(_) => {
            report.push(PreflightCheck::fail(
                "startup_config",
                "invalid_startup_config",
                "verify startup flags and environment variables (issuer, public_base_url, rp_origin, TTLs, residency, trusted_origins, valkey, and telemetry perimeter config)",
            ));
            None
        }
    };

    // 2. Secret and key file permissions (expect 0600/0400; refuse symlinks, group-write, world).
    report.push(check_all_secret_file_permissions(cfg));

    // 3. OperatorDoor socket directory (0750/2750, no group-write/other) and socket mode (0660).
    report.push(check_operator_door_permissions(
        cfg.operator_socket.as_deref(),
    ));

    // 4. Compile-time/schema erasure coverage of every `.personal()` table.
    match oxi_auth_pg::store::verify_erasure_coverage() {
        Ok(()) => report.push(PreflightCheck::pass(
            "erasure_coverage",
            "erasure_coverage_ok",
        )),
        Err(err) => report.push(PreflightCheck::fail(
            "erasure_coverage",
            "erasure_coverage_incomplete",
            err.to_string(),
        )),
    }

    // 5. Breached-password file.
    let password_gate = match breach_file::load_password_gate(cfg) {
        Ok(gate) => {
            report.push(PreflightCheck::pass("breach_file", "breach_file_valid"));
            Some(gate)
        }
        Err(_) => {
            report.push(PreflightCheck::fail(
                "breach_file",
                "breach_file_invalid",
                "set OXI_AUTH_BREACH_FILE to a valid breached-password filter built with `oxi-auth-server breach-file collect`",
            ));
            None
        }
    };

    // 6. Keyring file load (JSON schema, multi-kid domains, hex lengths).
    let keys = match cfg.keyring_file.as_deref() {
        Some(path) => match KeyFile::open(path) {
            Ok(keys) => {
                report.push(PreflightCheck::pass("keyring_file", "keyring_file_valid"));
                Some(keys)
            }
            Err(_) => {
                report.push(PreflightCheck::fail(
                    "keyring_file",
                    "keyring_file_invalid",
                    "fix JSON syntax, key hex lengths (64 hex chars), or duplicate kid entries in OXI_AUTH_KEYRING_FILE",
                ));
                None
            }
        },
        None => {
            report.push(PreflightCheck::fail(
                "keyring_file",
                "keyring_file_missing",
                "set OXI_AUTH_KEYRING_FILE (--keyring-file) to a 0600 SOPS/tmpfs JSON keyring file",
            ));
            None
        }
    };

    // 7. Pseudonym salt read (never echoed anywhere).
    let pseudonym_salt = match cfg.pseudonym_salt_file.as_deref() {
        Some(path) => match read_secret_file_to_string(path, "OXI_AUTH_PSEUDONYM_SALT_FILE") {
            Ok(raw) => Some(SecretString::new(raw.trim().to_owned())),
            Err(_) => None,
        },
        None => None,
    };

    // 8. Optional providers config + sign-in rules.
    let residency = validated
        .as_ref()
        .map(|v| v.residency_profile)
        .or_else(|| parse_residency(&cfg.residency).ok())
        .unwrap_or(ResidencyProfile::Gdpr);

    let mut providers = match cfg.providers_config_file.as_deref() {
        Some(path) => match load_providers_from_file(path, residency) {
            Ok(loaded) => Some(loaded),
            Err(_) => {
                report.push(PreflightCheck::fail(
                    "providers_config",
                    "providers_config_invalid",
                    "fix JSON syntax, allowed fields, or residency settings in OXI_AUTH_PROVIDERS_FILE",
                ));
                None
            }
        },
        None => Some(LoadedProviders {
            oauth_providers: BTreeMap::new(),
            oauth_allow_legacy_tls12: false,
            telegram_bots: BTreeMap::new(),
            bff_signing_keys: Vec::new(),
            mail_sender: None,
            sites: Vec::new(),
            sign_in_rules: None,
            trusted_networks: Vec::new(),
        }),
    };

    let sign_in_rules = match &providers {
        Some(loaded) => match load_sign_in_rules(
            cfg.sign_in_rules_file.as_deref(),
            loaded.sign_in_rules.clone(),
        ) {
            Ok(rules) => Some(rules),
            Err(_) => {
                report.push(PreflightCheck::fail(
                    "sign_in_rules",
                    "invalid_sign_in_rules",
                    "fix OXI_AUTH_SIGN_IN_RULES_FILE (--sign-in-rules-file) or sign_in_rules in OXI_AUTH_PROVIDERS_FILE (readable valid JSON, not specified in both, and valid sign-in rule combinations)",
                ));
                None
            }
        },
        None => None,
    };

    if cfg.erasure_journal_file.is_some() && cfg.erasure_base_mark.is_none() {
        report.push(PreflightCheck::fail(
            "erasure_journal_base_mark",
            "missing_erasure_base_mark",
            "set OXI_AUTH_ERASURE_BASE_MARK (--erasure-base-mark) whenever OXI_AUTH_ERASURE_JOURNAL_FILE is configured",
        ));
    }

    // 9. Connect PostgreSQL (checks connectivity, roles, logins, migrations, RLS, catalog).
    let pg_store = match cfg.database.connect(4).await {
        Ok(store) => Some(store),
        Err(_) => {
            report.push(PreflightCheck::fail(
                "database_and_migrations",
                "database_connect_failed",
                "verify PostgreSQL connectivity, OXI_AUTH_DATABASE_URL / OXI_AUTH_IDENTITY_DATABASE_URL, role permissions, and run oxi-auth-server migrate",
            ));
            None
        }
    };

    // 10. Validate passkey RP ID/origin consistency, sites, and password hasher explicitly so no
    // startup failure is ever silently skipped.
    let standard_providers = match validated.as_ref() {
        Some(v) => match StandardProviders::new(&v.passkeys) {
            Ok(sp) => {
                report.push(PreflightCheck::pass(
                    "passkey_config",
                    "passkey_config_valid",
                ));
                Some(sp)
            }
            Err(_) => {
                report.push(PreflightCheck::fail(
                    "passkey_config",
                    "invalid_passkey_config",
                    "ensure OXI_AUTH_RP_ID matches or is a domain suffix of OXI_AUTH_RP_ORIGIN host",
                ));
                None
            }
        },
        None => None,
    };

    let sites_opt = match (validated.as_ref(), providers.as_mut()) {
        (Some(v), Some(loaded)) => {
            let configured_sites = std::mem::take(&mut loaded.sites);
            let res = if configured_sites.is_empty() {
                Sites::single(&v.public_base_url)
            } else {
                Sites::new(configured_sites)
            };
            match res {
                Ok(sites) => Some(sites),
                Err(_) => {
                    report.push(PreflightCheck::fail(
                        "sites",
                        "invalid_sites_config",
                        "configure at least one valid, unique site origin in OXI_AUTH_PUBLIC_BASE_URL or OXI_AUTH_PROVIDERS_FILE",
                    ));
                    None
                }
            }
        }
        _ => None,
    };

    let hasher_opt = match password_hasher(cfg) {
        Ok(hasher) => Some(hasher),
        Err(_) => {
            report.push(PreflightCheck::fail(
                "password_hasher",
                "invalid_password_hasher",
                "verify OXI_AUTH_PASSWORD_PARALLEL and OXI_AUTH_PASSWORD_MAX_WAIT_SECS settings",
            ));
            None
        }
    };

    // 11. When all builder prerequisites are ready, run the exact `AuthBuilder::preflight()`!
    if let (
        Some(validated),
        Some(password_gate),
        Some(keys),
        Some(pseudonym_salt),
        Some(providers),
        Some(sign_in_rules),
        Some(pg_store),
        Some(standard_providers),
        Some(sites),
        Some(hasher),
        Some(access_ttl),
        Some(refresh_idle_ttl),
        Some(refresh_absolute_ttl),
    ) = (
        validated,
        password_gate,
        keys.as_ref(),
        pseudonym_salt.as_ref(),
        providers,
        sign_in_rules.as_ref(),
        pg_store.as_ref(),
        standard_providers,
        sites_opt,
        hasher_opt,
        Duration::try_seconds(cfg.access_ttl_secs),
        Duration::try_seconds(cfg.refresh_idle_ttl_secs),
        Duration::try_seconds(cfg.refresh_absolute_ttl_secs),
    ) {
        let mut trusted_networks = cfg.trusted_networks.clone();
        trusted_networks.extend(providers.trusted_networks);
        let mut builder = AuthRouterState::builder(AuthSetup {
            store: pg_store.clone(),
            providers: standard_providers.with_hasher(hasher),
            keys: keys.rings(),
            pseudonym_salt: pseudonym_salt.clone(),
            password_gate,
            sites,
            public_base_url: validated.public_base_url,
            title: cfg.service_name.clone(),
            session_cookie: SESSION_COOKIE_NAME.to_owned(),
            phone_country: cfg.phone_country,
        })
        .issuer(&validated.issuer)
        .audience(&validated.audience)
        .service_name(&cfg.service_name)
        .deployment_realm(&validated.deployment_realm)
        .clock(AuthRouterState::system_clock())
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
        .sign_in_rules(sign_in_rules.clone())
        .trusted_networks(trusted_networks);
        if let Some(cookie_name) = &cfg.access_token_cookie {
            builder = builder.access_token_cookie(cookie_name);
        }
        if let Some(sender) = providers.mail_sender {
            builder = builder.mail_sender(sender);
        }
        if let Some(mark) = cfg.erasure_base_mark {
            builder = builder.erasure_base_mark(mark);
        }

        let preflight_report = builder.preflight().await;
        report.extend(preflight_report.checks);
        report.push(check_signing_keys_against_database(pg_store, keys).await);
        pg_store.close().await;
        return report;
    }

    // Fallback: emit remaining offline and database checks so `doctor --json` is always
    // comprehensive even when an unrelated check (passkeys, breach file, keyring, DB) failed.
    append_offline_fallback_checks(
        &mut report,
        cfg,
        keys.as_ref(),
        pseudonym_salt.as_ref(),
        sign_in_rules.as_ref(),
    );

    if let Some(pg_store) = pg_store {
        append_database_fallback_checks(&mut report, cfg, &pg_store, keys.as_ref()).await;
        if let Some(keys) = keys.as_ref() {
            report.push(check_signing_keys_against_database(&pg_store, keys).await);
        }
        pg_store.close().await;
    }

    report
}

async fn append_database_fallback_checks(
    report: &mut PreflightReport,
    cfg: &ServerConfig,
    pg_store: &PgAuthStore,
    keys: Option<&KeyFile>,
) {
    match SessionStore::health_check(pg_store).await {
        Ok(()) => report.push(PreflightCheck::pass(
            "database_and_migrations",
            "database_and_migrations_ok",
        )),
        Err(_) => report.push(PreflightCheck::fail(
            "database_and_migrations",
            "database_readiness_failed",
            "database schema, roles, migrations, or erasure coverage check failed; run oxi-auth-server migrate",
        )),
    }

    match pg_store.readiness_state().await {
        Ok(state) => {
            if cfg
                .erasure_base_mark
                .is_some_and(|expected| state.base_mark != expected)
            {
                report.push(PreflightCheck::fail(
                    "erasure_readiness",
                    "erasure_base_mark_mismatch",
                    "database erasure_base.mark does not match expected OXI_AUTH_ERASURE_BASE_MARK; run oxi-auth-server recover before serving",
                ));
            } else if state.stop.is_some() {
                report.push(PreflightCheck::fail(
                    "erasure_readiness",
                    "erasure_replay_stopped",
                    "erasure journal replay stopped on a journal fault; run acknowledge-journal-damage or clear-recovery-stop, then recover",
                ));
            } else if state
                .recovery
                .as_ref()
                .is_some_and(|r| r.finished_at.is_none())
            {
                report.push(PreflightCheck::fail(
                    "erasure_readiness",
                    "erasure_recovery_incomplete",
                    "an erasure recovery is still open; finish oxi-auth-server recover before serving",
                ));
            } else {
                report.push(PreflightCheck::pass(
                    "erasure_readiness",
                    "erasure_readiness_ok",
                ));
            }
        }
        Err(_) => report.push(PreflightCheck::fail(
            "erasure_readiness",
            "erasure_state_unavailable",
            "could not read erasure_base/erasure_recovery state; ensure PostgreSQL is reachable and migrations are applied",
        )),
    }

    if let (Some(realm), Some(keys)) = (
        cfg.deployment_realm
            .as_deref()
            .and_then(|raw| validate_deployment_realm(raw).ok()),
        keys,
    ) {
        let now = Utc::now();
        let counts = match pg_store.sealed_secret_counts(now).await {
            Ok(counts) => counts,
            Err(_) => {
                report.push(PreflightCheck::fail(
                    "sealed_totp_samples",
                    "sealed_totp_store_unavailable",
                    "could not read stored TOTP secret counts from PostgreSQL; verify DB connectivity and migrations",
                ));
                return;
            }
        };
        let samples = match pg_store.sealed_secret_samples(now).await {
            Ok(samples) => samples,
            Err(_) => {
                report.push(PreflightCheck::fail(
                    "sealed_totp_samples",
                    "sealed_totp_store_unavailable",
                    "could not sample stored TOTP secrets from PostgreSQL; verify DB connectivity and migrations",
                ));
                return;
            }
        };
        let rings = keys.rings();
        let Ok(sealing) = rings.sealing().read() else {
            report.push(PreflightCheck::fail(
                "sealed_totp_samples",
                "sealing_ring_lock_poisoned",
                "sealing key ring lock is poisoned; restart the process with a clean key ring",
            ));
            return;
        };
        let missing = sealing.missing_keys(&counts.by_key());
        if !missing.is_empty() {
            report.push(PreflightCheck::fail(
                "sealed_totp_samples",
                "missing_sealing_key",
                format_missing_sealing_keys(&missing),
            ));
            return;
        }
        let unreadable = verify_sealed_totp_samples(&sealing, realm, &samples, now);
        if !unreadable.is_empty() {
            report.push(PreflightCheck::fail(
                "sealed_totp_samples",
                "unreadable_sealed_totp",
                format_unreadable_sealing_keys(&unreadable),
            ));
            return;
        }
        report.push(PreflightCheck::pass(
            "sealed_totp_samples",
            "sealed_totp_samples_ok",
        ));
    }
}

fn append_offline_fallback_checks(
    report: &mut PreflightReport,
    cfg: &ServerConfig,
    keys: Option<&KeyFile>,
    pseudonym_salt: Option<&SecretString>,
    sign_in_rules: Option<&SignInRules>,
) {
    match cfg.deployment_realm.as_deref().and_then(|raw| validate_deployment_realm(raw).ok()) {
        Some(_) => report.push(PreflightCheck::pass(
            "deployment_realm",
            "deployment_realm_valid",
        )),
        None => report.push(PreflightCheck::fail(
            "deployment_realm",
            "invalid_deployment_realm",
            "set OXI_AUTH_DEPLOYMENT_REALM (--deployment-realm) to a valid 1..=256 byte string without leading/trailing whitespace or control characters",
        )),
    }

    match pseudonym_salt {
        Some(salt) if salt.len() >= MIN_PSEUDONYM_SALT_CHARS => {
            report.push(PreflightCheck::pass(
                "pseudonym_salt",
                "pseudonym_salt_valid",
            ));
        }
        Some(_) => {
            report.push(PreflightCheck::fail(
                "pseudonym_salt",
                "pseudonym_salt_too_short",
                format!(
                    "OXI_AUTH_PSEUDONYM_SALT_FILE must contain at least {MIN_PSEUDONYM_SALT_CHARS} characters"
                ),
            ));
        }
        None => {
            report.push(PreflightCheck::fail(
                "pseudonym_salt",
                "pseudonym_salt_missing",
                "set OXI_AUTH_PSEUDONYM_SALT_FILE to a readable 0600 file containing at least 16 characters",
            ));
        }
    }

    if let Some(keys) = keys {
        report.push(check_signing_key_rings(&keys.rings()));
    }

    let session_cookie_ttl_secs = cfg.refresh_idle_ttl_secs.min(cfg.refresh_absolute_ttl_secs);
    if !(60..=3600).contains(&cfg.access_ttl_secs) {
        report.push(PreflightCheck::fail(
            "cookie_budget",
            "invalid_access_token_ttl",
            "set OXI_AUTH_ACCESS_TTL_SECS between 60 and 3600 seconds before sizing cookies",
        ));
    } else if session_cookie_ttl_secs <= 0 {
        report.push(PreflightCheck::fail(
            "cookie_budget",
            "invalid_session_cookie_ttl",
            "set refresh idle and absolute TTLs to positive values before sizing cookies",
        ));
    } else if let (Some(issuer), Some(audience)) = (cfg.issuer.as_deref(), cfg.audience.as_deref())
    {
        let owned_keys = keys
            .and_then(|k| {
                k.rings()
                    .access()
                    .read()
                    .ok()
                    .map(|r| r.signing_and_staged_key_profiles())
            })
            .unwrap_or_default();
        let key_refs: Vec<(&str, SigningAlgorithm)> = owned_keys
            .iter()
            .map(|(kid, alg)| (kid.as_str(), *alg))
            .collect();
        let default_rules = SignInRules::default();
        let rules_for_amr = sign_in_rules.unwrap_or(&default_rules);
        let amr = worst_case_amr_for_server(rules_for_amr, None, false, None);
        if let Some(cookie_name) = cfg.access_token_cookie.as_deref() {
            if AccessTokenCookie::new(cookie_name).is_err() {
                report.push(PreflightCheck::fail(
                    "cookie_budget",
                    "invalid_access_token_cookie_name",
                    "set OXI_AUTH_ACCESS_TOKEN_COOKIE to a valid __Host- prefixed ASCII [A-Za-z0-9_-] cookie name",
                ));
            } else {
                let policy = CookieBudgetPolicy::for_access_token_cookie(
                    cookie_name,
                    issuer,
                    audience,
                    amr,
                    false,
                    false,
                );
                report.push(check_cookie_budget_with_policy(&policy, &key_refs));
            }
        } else {
            let cookie_ttl_secs = session_cookie_ttl_secs.max(cfg.access_ttl_secs);
            let policy = CookieBudgetPolicy {
                cookie_name: SESSION_COOKIE_NAME.to_owned(),
                attributes: CookieAttributes::StrictPersistent {
                    max_age_secs: cookie_ttl_secs,
                },
                issuer: issuer.to_owned(),
                audience: audience.to_owned(),
                amr,
                scopes: vec!["openid".to_owned(), "profile".to_owned()],
                min_client_id_bytes: DEFAULT_CLIENT_ID_BYTES,
                max_client_id_bytes: MAX_WORST_CASE_CLIENT_ID_BYTES,
                allow_json_escaped_client_id: false,
                include_dpop_cnf: false,
            };
            let has_pq = key_refs
                .iter()
                .any(|(_, alg)| *alg != SigningAlgorithm::EdDsa);
            if has_pq {
                report.push(check_header_token_budget_with_policy(&policy, &key_refs));
            } else {
                report.push(check_cookie_budget_with_policy(&policy, &key_refs));
            }
        }
    } else {
        report.push(PreflightCheck::fail(
            "cookie_budget",
            "cookie_budget_uncomputable",
            "set --issuer and --audience before sizing cookies",
        ));
    }

    if !report.checks.iter().any(|c| c.id == "sign_in_rules")
        && let Some(rules) = sign_in_rules
    {
        if let Err(err) = rules.validate() {
            report.push(PreflightCheck::fail(
                "sign_in_rules",
                "invalid_sign_in_rules",
                err.to_string(),
            ));
        } else if rules.is_open(FirstStep::Own) {
            report.push(PreflightCheck::fail(
                "sign_in_rules",
                "missing_person_finder",
                "standalone oxi-auth-server has no custom PersonFinder; disable FirstStep::Own or embed oxi-auth-axum",
            ));
        } else if rules.is_open(FirstStep::PhoneCode) {
            report.push(PreflightCheck::fail(
                "sign_in_rules",
                "missing_phone_sender",
                "standalone oxi-auth-server has no PhoneSender; disable FirstStep::PhoneCode or embed oxi-auth-axum",
            ));
        } else {
            report.push(PreflightCheck::pass("sign_in_rules", "sign_in_rules_valid"));
        }
    }
}

/// Read-only verification that the active signing keys in `OXI_AUTH_KEYRING_FILE` do not
/// contradict persisted `signing_keys` rows in PostgreSQL (not retired/revoked, matching pubkey).
async fn check_signing_keys_against_database(
    pg_store: &PgAuthStore,
    keys: &KeyFile,
) -> PreflightCheck {
    let rings = keys.rings();
    for (domain, ring_lock) in [
        (KeyDomain::AccessJwt, rings.access()),
        (KeyDomain::IdJwt, rings.id()),
    ] {
        let persisted = match pg_store.list_key_metadata(domain).await {
            Ok(rows) => rows,
            Err(_) => {
                return PreflightCheck::fail(
                    "signing_keys_database",
                    "signing_keys_store_unavailable",
                    "could not read signing_keys table from PostgreSQL; verify DB connectivity and migrations",
                );
            }
        };
        let Ok(ring) = ring_lock.read() else {
            return PreflightCheck::fail(
                "signing_keys_database",
                "key_ring_lock_poisoned",
                "signing key ring lock is poisoned; restart the process with a clean key ring",
            );
        };
        let Some(kid) = ring.configured_signer_kid() else {
            return PreflightCheck::fail(
                "signing_keys_database",
                "missing_configured_signer",
                "configure an active Ed25519 key in OXI_AUTH_KEYRING_FILE",
            );
        };
        let Some(pubkey_b64) = ring.configured_signer_public_x_b64() else {
            return PreflightCheck::fail(
                "signing_keys_database",
                "missing_configured_signer",
                "configure an active Ed25519 key in OXI_AUTH_KEYRING_FILE",
            );
        };
        if let Some(existing) = persisted.iter().find(|row| row.kid == kid) {
            if matches!(existing.state, KeyState::Revoked | KeyState::Retired) {
                return PreflightCheck::fail(
                    "signing_keys_database",
                    "signing_key_retired_or_revoked",
                    format!(
                        "configured {} active_kid is already {} in PostgreSQL signing_keys; generate a fresh key with a new kid",
                        domain.as_str(),
                        existing.state.as_str()
                    ),
                );
            }
            if existing.public_x_b64 != pubkey_b64 {
                return PreflightCheck::fail(
                    "signing_keys_database",
                    "signing_key_material_mismatch",
                    format!(
                        "configured {} key bytes do not match persisted public key in PostgreSQL signing_keys; generate a fresh kid",
                        domain.as_str()
                    ),
                );
            }
        }
    }
    PreflightCheck::pass("signing_keys_database", "signing_keys_database_consistent")
}

fn check_all_secret_file_permissions(cfg: &ServerConfig) -> PreflightCheck {
    let files: [(&'static str, Option<&Path>, bool); 4] = [
        ("OXI_AUTH_KEYRING_FILE", cfg.keyring_file.as_deref(), true),
        (
            "OXI_AUTH_PSEUDONYM_SALT_FILE",
            cfg.pseudonym_salt_file.as_deref(),
            true,
        ),
        (
            "OXI_AUTH_PROVIDERS_FILE",
            cfg.providers_config_file.as_deref(),
            false,
        ),
        (
            "OXI_AUTH_ERASURE_JOURNAL_FILE",
            cfg.erasure_journal_file.as_deref(),
            false,
        ),
    ];

    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    for (label, path, required) in files {
        match path {
            None if required => failures.push(format!("{label} is not set")),
            None => {}
            Some(path) => match inspect_secret_file(path, label) {
                FilePermStatus::Ok => {}
                FilePermStatus::Warn(msg) => warnings.push(msg),
                FilePermStatus::Fail(msg) => failures.push(msg),
            },
        }
    }

    if !failures.is_empty() {
        return PreflightCheck::fail(
            "secret_file_permissions",
            "secret_file_permissions_too_open",
            format!(
                "{}; restrict secret files to mode 0600 or 0400",
                failures.join("; ")
            ),
        );
    }
    if !warnings.is_empty() {
        return PreflightCheck::warn(
            "secret_file_permissions",
            "secret_file_group_readable",
            format!(
                "{}; prefer mode 0600 or 0400 unless a dedicated service group reads them",
                warnings.join("; ")
            ),
        );
    }
    PreflightCheck::pass("secret_file_permissions", "secret_file_permissions_ok")
}

enum FilePermStatus {
    Ok,
    Warn(String),
    Fail(String),
}

fn inspect_secret_file(path: &Path, label: &str) -> FilePermStatus {
    let sym = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => return FilePermStatus::Fail(format!("{label} does not exist or is unreadable")),
    };
    if sym.file_type().is_symlink() {
        return FilePermStatus::Fail(format!("{label} must not be a symbolic link"));
    }
    if !sym.file_type().is_file() {
        return FilePermStatus::Fail(format!("{label} must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = sym.permissions().mode() & 0o7777;
        if mode & 0o027 != 0 {
            return FilePermStatus::Fail(format!(
                "{label} has overly permissive mode {mode:04o} (group-writable or world-accessible)"
            ));
        }
        if mode & 0o040 != 0 {
            return FilePermStatus::Warn(format!("{label} has group-readable mode {mode:04o}"));
        }
    }
    FilePermStatus::Ok
}

fn check_operator_door_permissions(socket_path: Option<&Path>) -> PreflightCheck {
    let Some(socket) = socket_path else {
        return PreflightCheck::pass("operator_door_permissions", "operator_door_disabled");
    };
    let Some(folder) = socket.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return PreflightCheck::fail(
            "operator_door_permissions",
            "operator_door_dir_missing",
            "set --operator-socket to a path inside a dedicated directory with mode 0750 or 2750",
        );
    };
    let dir_meta = match std::fs::symlink_metadata(folder) {
        Ok(meta) => meta,
        Err(_) => {
            return PreflightCheck::fail(
                "operator_door_permissions",
                "operator_door_dir_missing",
                "create the OperatorDoor socket directory owned by the server user with mode 0750 or 2750",
            );
        }
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return PreflightCheck::fail(
            "operator_door_permissions",
            "operator_door_dir_invalid",
            "OperatorDoor socket parent must be a real directory (not a symlink) with mode 0750 or 2750",
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let dir_mode = dir_meta.permissions().mode() & 0o7777;
        if dir_mode & 0o027 != 0 {
            return PreflightCheck::fail(
                "operator_door_permissions",
                "operator_door_dir_permissions_too_open",
                format!(
                    "OperatorDoor directory has overly permissive mode {dir_mode:04o} (group-writable or reachable by others); chmod 2750 or 0750"
                ),
            );
        }
        if let Ok(sock_meta) = std::fs::symlink_metadata(socket) {
            if !sock_meta.file_type().is_socket() {
                return PreflightCheck::fail(
                    "operator_door_permissions",
                    "operator_door_not_a_socket",
                    "an existing non-socket file occupies --operator-socket; remove it before starting the server",
                );
            }
            let sock_mode = sock_meta.permissions().mode() & 0o777;
            if sock_mode != 0o660 {
                return PreflightCheck::fail(
                    "operator_door_permissions",
                    "operator_door_socket_permissions_invalid",
                    format!(
                        "existing OperatorDoor socket has mode {sock_mode:04o} (expected 0660); remove or restart server to stage with 0660"
                    ),
                );
            }
        }
    }

    PreflightCheck::pass("operator_door_permissions", "operator_door_permissions_ok")
}

fn print_table(report: &PreflightReport) {
    println!("STATUS  CHECK                       CODE                                REMEDIATION");
    for check in &report.checks {
        let status = match check.status {
            PreflightStatus::Pass => "PASS",
            PreflightStatus::Warn => "WARN",
            PreflightStatus::Fail => "FAIL",
        };
        if check.remediation.is_empty() {
            println!("{status:<6}  {:<26}  {}", check.id, check.code);
        } else {
            println!(
                "{status:<6}  {:<26}  {:<34}  {}",
                check.id, check.code, check.remediation
            );
        }
    }
    let failed = report.failures().count();
    let warned = report.warnings().count();
    let verdict = if report.ok { "OK" } else { "FAILED" };
    println!(
        "Result: {verdict} ({} checks, {failed} failed, {warned} warnings)",
        report.checks.len()
    );
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[tokio::test]
    async fn doctor_report_never_leaks_trusted_origin_credentials_or_missing_file_paths() {
        let missing_rules = "/nonexistent/secret-rules-dir-sentinel/sign-in-rules.json";
        let missing_perimeter = "/nonexistent/secret-perimeter-dir-sentinel/perimeter.json";
        let cfg = ServerConfig::try_parse_from([
            "oxi-auth-server",
            "--trusted-origins",
            "https://alice:supersecret@example.com",
            "--sign-in-rules-file",
            missing_rules,
            "--telemetry-perimeter-file",
            missing_perimeter,
            "--database-url",
            "postgres://app:DbPassUnitSentinel@127.0.0.1:1/auth",
            "--shared-login",
        ])
        .unwrap();

        let report = collect_report(&cfg).await;
        assert!(!report.ok);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "startup_config" && c.code == "invalid_startup_config")
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "sign_in_rules" && c.code == "invalid_sign_in_rules")
        );

        let json = serde_json::to_string_pretty(&report).unwrap();
        let debug = format!("{report:?}");
        for (format_name, text) in [("json", json.as_str()), ("debug", debug.as_str())] {
            for forbidden in [
                "supersecret",
                "alice",
                missing_rules,
                "secret-rules-dir-sentinel",
                "sign-in-rules.json",
                missing_perimeter,
                "secret-perimeter-dir-sentinel",
                "perimeter.json",
                "DbPassUnitSentinel",
                "os error",
                "No such file",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "doctor {format_name} leaked `{forbidden}`:\n{text}"
                );
            }
        }
    }
}
