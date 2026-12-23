//! Preflight diagnostics for [`AuthBuilder`] and [`AuthRouterState`].
//!
//! Runs every configuration, key-ring, cookie-budget, sign-in-rule, database, erasure, and
//! sealed-TOTP check and returns a structured, secret-free [`PreflightReport`].

use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::dpop::DpopMode;
use oxi_auth_core::keys::{SharedKeyRing, SigningAlgorithm};
use oxi_auth_core::ports::{
    ErasureStore, FactorStore, SessionStore, format_unreadable_sealing_keys,
    verify_sealed_totp_samples,
};
use oxi_auth_core::preflight::{
    CookieAttributes, CookieBudgetPolicy, DEFAULT_CLIENT_ID_BYTES, MAX_WORST_CASE_CLIENT_ID_BYTES,
    PreflightCheck, PreflightReport, TELEGRAM_CLIENT_ID_BYTES, check_cookie_budget_with_policy,
    check_header_token_budget_with_policy, check_signing_key_rings_parts,
    worst_case_amr_for_server,
};
use oxi_auth_core::secret::{
    SealingKeyRing, format_missing_sealing_keys, validate_deployment_realm,
};
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_core::{AuthError, Clock};
use uuid::Uuid;

use crate::builder::{AuthBuilder, AuthProviders, AuthStore, MAX_SESSION_TTL};
use crate::cookies::{AccessTokenCookie, SessionCookie};
use crate::state::AuthRouterState;

const MIN_SALT_CHARS: usize = 16;
const DEFAULT_ACCESS_COOKIE_NAME: &str = "__Host-oxi_access";

struct StaticPreflight<'a> {
    deployment_realm: &'a str,
    pseudonym_salt_len: usize,
    issuer: &'a str,
    audience: &'a str,
    access_token_ttl: Duration,
    refresh_idle_ttl: Duration,
    refresh_absolute_ttl: Duration,
    session_cookie: &'a str,
    session_cookie_ttl_secs: i64,
    access_token_cookie: Option<&'a str>,
    dpop_mode: DpopMode,
    longest_oauth_kind_len: Option<usize>,
    has_telegram_bots: bool,
    max_own_way_len: Option<usize>,
    access_ring: &'a SharedKeyRing,
    id_ring: &'a SharedKeyRing,
    sealing_ring: &'a Arc<RwLock<SealingKeyRing>>,
    refresh_ring: &'a Arc<RwLock<SealingKeyRing>>,
    sign_in_rules: &'a SignInRules,
    has_finders: bool,
    has_phone_sender: bool,
    has_mail_sender: bool,
    erasure_base_mark: Option<Uuid>,
    clock: &'a dyn Clock,
}

fn check_static_checks(input: &StaticPreflight<'_>) -> (Option<String>, Vec<PreflightCheck>) {
    let mut checks = Vec::with_capacity(6);

    // 1. Deployment realm validation.
    let valid_realm = match validate_deployment_realm(input.deployment_realm) {
        Ok(realm) => {
            checks.push(PreflightCheck::pass(
                "deployment_realm",
                "deployment_realm_valid",
            ));
            Some(realm.to_owned())
        }
        Err(_) => {
            checks.push(PreflightCheck::fail(
                "deployment_realm",
                "invalid_deployment_realm",
                "set deployment_realm (OXI_AUTH_DEPLOYMENT_REALM) to a non-empty 1..=256 byte string without leading/trailing whitespace or control characters",
            ));
            None
        }
    };

    // 2. Pseudonym salt length (never prints salt contents).
    if input.pseudonym_salt_len >= MIN_SALT_CHARS {
        checks.push(PreflightCheck::pass(
            "pseudonym_salt",
            "pseudonym_salt_valid",
        ));
    } else {
        checks.push(PreflightCheck::fail(
            "pseudonym_salt",
            "pseudonym_salt_too_short",
            format!("provide a pseudonym_salt of at least {MIN_SALT_CHARS} characters"),
        ));
    }

    // 3. Token and session TTL bounds (exact parity with `AuthBuilder::build()`).
    checks.push(check_token_and_session_ttls(input));

    // 4. Access/ID/sealing/refresh key rings.
    checks.push(check_signing_key_rings_parts(
        input.access_ring,
        input.id_ring,
        input.sealing_ring,
        input.refresh_ring,
    ));

    // 5. Browser cookie budget (<= 4096 B) on worst-case issued access token.
    checks.push(check_browser_cookie_budget(input));

    // 6. Sign-in rules and connected port consistency.
    checks.push(check_sign_in_rules_and_ports(
        input.sign_in_rules,
        input.has_finders,
        input.has_phone_sender,
        input.has_mail_sender,
    ));

    (valid_realm, checks)
}

fn check_token_and_session_ttls(input: &StaticPreflight<'_>) -> PreflightCheck {
    if !(Duration::minutes(1)..=Duration::hours(1)).contains(&input.access_token_ttl) {
        return PreflightCheck::fail(
            "token_and_session_ttls",
            "invalid_access_token_ttl",
            "set access_token_ttl between 1 minute and 1 hour (60..=3600 seconds)",
        );
    }
    let session_bounds = Duration::minutes(5)..=MAX_SESSION_TTL;
    if !session_bounds.contains(&input.refresh_idle_ttl)
        || !session_bounds.contains(&input.refresh_absolute_ttl)
    {
        return PreflightCheck::fail(
            "token_and_session_ttls",
            "invalid_session_ttl",
            "set refresh_idle_ttl and refresh_absolute_ttl between 5 minutes and 365 days",
        );
    }
    if input.session_cookie_ttl_secs <= 0 {
        return PreflightCheck::fail(
            "token_and_session_ttls",
            "invalid_session_cookie_ttl",
            "set session lifetime so the session cookie Max-Age is positive (5 minutes to 365 days)",
        );
    }
    PreflightCheck::pass("token_and_session_ttls", "token_and_session_ttls_valid")
}

fn check_browser_cookie_budget(input: &StaticPreflight<'_>) -> PreflightCheck {
    if !(Duration::minutes(1)..=Duration::hours(1)).contains(&input.access_token_ttl) {
        return PreflightCheck::fail(
            "cookie_budget",
            "invalid_access_token_ttl",
            "set access_token_ttl between 1 minute and 1 hour (60..=3600 seconds) before sizing cookies",
        );
    }
    if input.session_cookie_ttl_secs <= 0 {
        return PreflightCheck::fail(
            "cookie_budget",
            "invalid_session_cookie_ttl",
            "set session lifetime to a positive duration between 5 minutes and 365 days",
        );
    }
    if SessionCookie::new(input.session_cookie, input.session_cookie_ttl_secs).is_err() {
        return PreflightCheck::fail(
            "cookie_budget",
            "invalid_session_cookie_name",
            "set session_cookie to a valid __Host- prefixed ASCII [A-Za-z0-9_-] cookie name",
        );
    }

    let owned_keys = input
        .access_ring
        .read()
        .map(|ring| ring.signing_and_staged_key_profiles())
        .unwrap_or_default();
    let key_refs: Vec<(&str, SigningAlgorithm)> = owned_keys
        .iter()
        .map(|(kid, alg)| (kid.as_str(), *alg))
        .collect();
    let amr = worst_case_amr_for_server(
        input.sign_in_rules,
        input.longest_oauth_kind_len,
        input.has_telegram_bots,
        input.max_own_way_len,
    );
    let include_dpop_cnf = input.dpop_mode != DpopMode::Disabled;

    if let Some(access_cookie_name) = input.access_token_cookie {
        if AccessTokenCookie::new(access_cookie_name).is_err() {
            return PreflightCheck::fail(
                "cookie_budget",
                "invalid_access_token_cookie_name",
                "set access_token_cookie to a valid __Host- prefixed ASCII [A-Za-z0-9_-] cookie name",
            );
        }
        let policy = CookieBudgetPolicy::for_access_token_cookie(
            access_cookie_name,
            input.issuer,
            input.audience,
            amr,
            input.has_telegram_bots,
            include_dpop_cnf,
        );
        return check_cookie_budget_with_policy(&policy, &key_refs);
    }

    let cookie_name = if input.session_cookie.len() >= DEFAULT_ACCESS_COOKIE_NAME.len() {
        input.session_cookie
    } else {
        DEFAULT_ACCESS_COOKIE_NAME
    };
    let cookie_ttl_secs = input
        .session_cookie_ttl_secs
        .max(input.access_token_ttl.num_seconds());
    let policy = CookieBudgetPolicy {
        cookie_name: cookie_name.to_owned(),
        attributes: CookieAttributes::StrictPersistent {
            max_age_secs: cookie_ttl_secs,
        },
        issuer: input.issuer.to_owned(),
        audience: input.audience.to_owned(),
        amr,
        scopes: vec!["openid".to_owned(), "profile".to_owned()],
        min_client_id_bytes: if input.has_telegram_bots {
            TELEGRAM_CLIENT_ID_BYTES
        } else {
            DEFAULT_CLIENT_ID_BYTES
        },
        max_client_id_bytes: MAX_WORST_CASE_CLIENT_ID_BYTES,
        allow_json_escaped_client_id: false,
        include_dpop_cnf,
    };
    // When browser access-token cookie transport is disabled (header-only Bearer/DPoP mode) and a
    // post-quantum key is active/staged, validate against the 8192 B verifier header limit so valid
    // header-only ML-DSA-65 deployments pass preflight/doctor.
    let has_pq_key = key_refs
        .iter()
        .any(|(_, alg)| *alg != SigningAlgorithm::EdDsa);
    if has_pq_key {
        return check_header_token_budget_with_policy(&policy, &key_refs);
    }
    check_cookie_budget_with_policy(&policy, &key_refs)
}

fn check_sign_in_rules_and_ports(
    rules: &SignInRules,
    has_finders: bool,
    has_phone_sender: bool,
    has_mail_sender: bool,
) -> PreflightCheck {
    if let Err(err) = rules.validate() {
        return PreflightCheck::fail("sign_in_rules", "invalid_sign_in_rules", err.to_string());
    }
    let own_open = rules.is_open(FirstStep::Own);
    if own_open && !has_finders {
        return PreflightCheck::fail(
            "sign_in_rules",
            "missing_person_finder",
            "FirstStep::Own is enabled without a connected PersonFinder; register a finder via AuthBuilder::person_finder or remove FirstStep::Own",
        );
    }
    if !own_open && has_finders {
        return PreflightCheck::fail(
            "sign_in_rules",
            "unexpected_person_finder",
            "a PersonFinder is registered while FirstStep::Own is disabled; add FirstStep::Own (with FirstStep::EmailCode) to sign-in rules or remove the finder",
        );
    }
    if own_open && !rules.is_open(FirstStep::EmailCode) {
        return PreflightCheck::fail(
            "sign_in_rules",
            "own_way_missing_email_code",
            "FirstStep::Own requires FirstStep::EmailCode in sign-in rules; enable FirstStep::EmailCode or disable FirstStep::Own",
        );
    }
    if rules.is_open(FirstStep::PhoneCode) && !has_phone_sender {
        return PreflightCheck::fail(
            "sign_in_rules",
            "missing_phone_sender",
            "FirstStep::PhoneCode is enabled without a connected PhoneSender; configure AuthBuilder::phone_sender or remove FirstStep::PhoneCode",
        );
    }
    let needs_mail = rules.is_open(FirstStep::EmailCode) || rules.email_code_counts;
    if needs_mail && !has_mail_sender {
        return PreflightCheck::warn(
            "sign_in_rules",
            "missing_mail_sender",
            "email codes are enabled without a configured MailSender; configure mail so codes and security letters can be delivered",
        );
    }
    PreflightCheck::pass("sign_in_rules", "sign_in_rules_valid")
}

fn sanitize_db_error(err: &AuthError) -> String {
    match err {
        AuthError::InvalidConfig(detail) => format!(
            "database schema, roles, migrations, or erasure coverage check failed: {detail}"
        ),
        AuthError::StoreUnavailable(_) => {
            "database is unreachable or unhealthy; verify PostgreSQL connectivity, credentials, and run oxi-auth-server migrate".to_owned()
        }
        AuthError::Busy => {
            "database check timed out waiting for a lock; retry once concurrent migrations or operations finish".to_owned()
        }
        _ => "database readiness verification failed; check PostgreSQL logs and run oxi-auth-server migrate".to_owned(),
    }
}

async fn check_erasure_readiness<E: ErasureStore + ?Sized>(
    erasure: &E,
    expected_base_mark: Option<Uuid>,
) -> PreflightCheck {
    let state = match erasure.readiness_state().await {
        Ok(state) => state,
        Err(_) => {
            return PreflightCheck::fail(
                "erasure_readiness",
                "erasure_state_unavailable",
                "could not read erasure_base/erasure_recovery state; ensure PostgreSQL is reachable and migrations are applied",
            );
        }
    };

    if expected_base_mark.is_some_and(|expected| state.base_mark != expected) {
        return PreflightCheck::fail(
            "erasure_readiness",
            "erasure_base_mark_mismatch",
            "database erasure_base.mark does not match expected OXI_AUTH_ERASURE_BASE_MARK; run oxi-auth-server recover before serving",
        );
    }
    if state.stop.is_some() {
        return PreflightCheck::fail(
            "erasure_readiness",
            "erasure_replay_stopped",
            "erasure journal replay stopped on a journal fault; run acknowledge-journal-damage or clear-recovery-stop, then recover",
        );
    }
    if state
        .recovery
        .as_ref()
        .is_some_and(|r| r.finished_at.is_none())
    {
        return PreflightCheck::fail(
            "erasure_readiness",
            "erasure_recovery_incomplete",
            "an erasure recovery is still open; finish oxi-auth-server recover before serving",
        );
    }
    PreflightCheck::pass("erasure_readiness", "erasure_readiness_ok")
}

async fn check_sealed_totp_samples<F: FactorStore + ?Sized>(
    factors: &F,
    sealing_ring: &Arc<RwLock<SealingKeyRing>>,
    valid_realm: Option<&str>,
    now: DateTime<Utc>,
) -> PreflightCheck {
    let Some(realm) = valid_realm else {
        return PreflightCheck::fail(
            "sealed_totp_samples",
            "sealed_totp_skipped_invalid_realm",
            "fix deployment_realm before verifying stored TOTP secrets against sealing_keys",
        );
    };

    let counts = match factors.sealed_secret_counts(now).await {
        Ok(counts) => counts,
        Err(_) => {
            return PreflightCheck::fail(
                "sealed_totp_samples",
                "sealed_totp_store_unavailable",
                "could not read stored TOTP secret counts from PostgreSQL; verify DB connectivity and migrations",
            );
        }
    };
    let samples = match factors.sealed_secret_samples(now).await {
        Ok(samples) => samples,
        Err(_) => {
            return PreflightCheck::fail(
                "sealed_totp_samples",
                "sealed_totp_store_unavailable",
                "could not sample stored TOTP secrets from PostgreSQL; verify DB connectivity and migrations",
            );
        }
    };

    let Ok(sealing) = sealing_ring.read() else {
        return PreflightCheck::fail(
            "sealed_totp_samples",
            "sealing_ring_lock_poisoned",
            "sealing key ring lock is poisoned; restart the process with a clean key ring",
        );
    };

    let missing = sealing.missing_keys(&counts.by_key());
    if !missing.is_empty() {
        return PreflightCheck::fail(
            "sealed_totp_samples",
            "missing_sealing_key",
            format_missing_sealing_keys(&missing),
        );
    }

    let unreadable = verify_sealed_totp_samples(&sealing, realm, &samples, now);
    if !unreadable.is_empty() {
        return PreflightCheck::fail(
            "sealed_totp_samples",
            "unreadable_sealed_totp",
            format_unreadable_sealing_keys(&unreadable),
        );
    }

    PreflightCheck::pass("sealed_totp_samples", "sealed_totp_samples_ok")
}

impl<S: AuthStore, P: AuthProviders> AuthBuilder<S, P> {
    /// Run non-mutating preflight diagnostics on this builder without consuming it.
    ///
    /// Checks `deployment_realm`, `pseudonym_salt`, signing/sealing/refresh key rings, worst-case
    /// browser cookie size budget (`<= 4096 B`), `SignInRules` and connected port consistency
    /// (`PersonFinder`, `PhoneSender`, `MailSender`), database connectivity / migrations / erasure
    /// coverage (`SessionStore::health_check`), erasure readiness, and `verify_sealed_totp_samples`.
    pub async fn preflight(&self) -> PreflightReport {
        let identity = (
            self.deployment_realm.as_deref(),
            self.issuer.as_deref().filter(|s| !s.trim().is_empty()),
            self.audience.as_deref().filter(|s| !s.trim().is_empty()),
        );
        let (Some(deployment_realm), Some(issuer), Some(audience)) = identity else {
            let mut report = PreflightReport::new();
            for (field, value) in [
                ("deployment_realm", identity.0),
                ("issuer", identity.1),
                ("audience", identity.2),
            ] {
                if value.is_none() {
                    report.push(PreflightCheck::fail(
                        field,
                        "missing_identity_setting",
                        format!("set {field} explicitly on AuthBuilder"),
                    ));
                }
            }
            return report;
        };

        let input = StaticPreflight {
            deployment_realm,
            pseudonym_salt_len: self.setup.pseudonym_salt.len(),
            issuer,
            audience,
            access_token_ttl: self.access_token_ttl,
            refresh_idle_ttl: self.refresh_idle_ttl,
            refresh_absolute_ttl: self.refresh_absolute_ttl,
            session_cookie: &self.setup.session_cookie,
            session_cookie_ttl_secs: self
                .refresh_idle_ttl
                .min(self.refresh_absolute_ttl)
                .num_seconds(),
            access_token_cookie: self.access_token_cookie.as_deref(),
            dpop_mode: self.dpop_mode,
            longest_oauth_kind_len: self
                .oauth_providers
                .values()
                .map(|p| p.kind.as_str().len())
                .max(),
            has_telegram_bots: !self.telegram_bots.is_empty(),
            max_own_way_len: self.finders.keys().map(String::len).max(),
            access_ring: self.setup.keys.access(),
            id_ring: self.setup.keys.id(),
            sealing_ring: self.setup.keys.sealing(),
            refresh_ring: self.setup.keys.refresh(),
            sign_in_rules: &self.sign_in_rules,
            has_finders: !self.finders.is_empty(),
            has_phone_sender: self.phone_sender.is_some(),
            has_mail_sender: self.mail_sender.is_some(),
            erasure_base_mark: self.erasure_base_mark,
            clock: self.clock.as_ref(),
        };

        let (valid_realm, mut checks) = check_static_checks(&input);

        let db_result = match &self.sessions {
            Some(sessions) => sessions.health_check().await,
            None => SessionStore::health_check(&self.setup.store).await,
        };
        match db_result {
            Ok(()) => checks.push(PreflightCheck::pass(
                "database_and_migrations",
                "database_ready",
            )),
            Err(err) => checks.push(PreflightCheck::fail(
                "database_and_migrations",
                "database_check_failed",
                sanitize_db_error(&err),
            )),
        }

        checks.push(check_erasure_readiness(&self.setup.store, input.erasure_base_mark).await);

        let now = input.clock.now();
        let totp_check = match &self.factors {
            Some(factors) => {
                check_sealed_totp_samples(
                    factors.as_ref(),
                    input.sealing_ring,
                    valid_realm.as_deref(),
                    now,
                )
                .await
            }
            None => {
                check_sealed_totp_samples(
                    &self.setup.store,
                    input.sealing_ring,
                    valid_realm.as_deref(),
                    now,
                )
                .await
            }
        };
        checks.push(totp_check);

        PreflightReport::from_checks(checks)
    }
}

impl AuthRouterState {
    /// Run non-mutating preflight diagnostics on a built [`AuthRouterState`].
    pub async fn preflight(&self) -> PreflightReport {
        let input = StaticPreflight {
            deployment_realm: &self.deployment_realm,
            pseudonym_salt_len: self.pseudonym_salt.len(),
            issuer: self.jwt.issuer(),
            audience: self.jwt.audience(),
            access_token_ttl: self.access_token_ttl,
            refresh_idle_ttl: self.refresh_idle_ttl,
            refresh_absolute_ttl: self.refresh_absolute_ttl,
            session_cookie: self.refresh_cookie.name(),
            session_cookie_ttl_secs: self
                .refresh_idle_ttl
                .min(self.refresh_absolute_ttl)
                .num_seconds(),
            access_token_cookie: self
                .access_token_cookie
                .as_ref()
                .map(AccessTokenCookie::name),
            dpop_mode: self.dpop_mode,
            longest_oauth_kind_len: self
                .oauth_providers
                .values()
                .map(|p| p.kind.as_str().len())
                .max(),
            has_telegram_bots: !self.telegram_bots.is_empty(),
            max_own_way_len: self.finders.keys().map(String::len).max(),
            access_ring: self.jwt.access_key_ring(),
            id_ring: self.jwt.id_key_ring(),
            sealing_ring: &self.sealing_keys,
            refresh_ring: &self.refresh_keys,
            sign_in_rules: &self.sign_in_rules,
            has_finders: !self.finders.is_empty(),
            has_phone_sender: self.phone_sender.is_some(),
            has_mail_sender: self.mail_sender.is_some(),
            erasure_base_mark: self.erasure_base_mark,
            clock: self.clock.as_ref(),
        };

        let (valid_realm, mut checks) = check_static_checks(&input);

        match self.sessions.health_check().await {
            Ok(()) => checks.push(PreflightCheck::pass(
                "database_and_migrations",
                "database_ready",
            )),
            Err(err) => checks.push(PreflightCheck::fail(
                "database_and_migrations",
                "database_check_failed",
                sanitize_db_error(&err),
            )),
        }

        checks.push(check_erasure_readiness(self.erasure.as_ref(), input.erasure_base_mark).await);

        let now = input.clock.now();
        checks.push(
            check_sealed_totp_samples(
                self.factors.as_ref(),
                input.sealing_ring,
                valid_realm.as_deref(),
                now,
            )
            .await,
        );

        PreflightReport::from_checks(checks)
    }
}

#[cfg(test)]
mod tests {
    use oxi_auth_core::SecretString;
    use oxi_auth_core::preflight::measure_access_token_cookie_bytes;

    use crate::cookies::SessionCookie;

    #[test]
    fn cookie_budget_measurement_matches_real_session_cookie_header_length_exactly() {
        let token = SecretString::new("a".repeat(1200));
        for ttl_secs in [60, 900, 3600, 604_800, 2_592_000, 31_536_000] {
            let cookie = SessionCookie::new("__Host-oxi_refresh", ttl_secs).unwrap();
            let header = cookie.issue(&token).unwrap();
            assert_eq!(
                measure_access_token_cookie_bytes(cookie.name(), 1200, ttl_secs),
                header.len(),
                "byte length mismatch for ttl_secs={ttl_secs}"
            );
        }
    }
}
