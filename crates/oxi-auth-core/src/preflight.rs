//! Structured preflight diagnostics and browser cookie-size budget checks.
//!
//! Pure domain types and calculations (zero I/O). Remediation strings must never include secrets,
//! key material, database passwords, tokens, or personal data.

use std::sync::{Arc, RwLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use oxi_auth_verify_core::{ACCESS_TOKEN_TYP, MAX_TOKEN_BYTES, PrincipalKind};
use serde::Serialize;
use uuid::Uuid;

use crate::claims::{AccessTokenPayload, AccessTokenSpec};
use crate::dpop::ConfirmationClaim;
use crate::error::{AuthError, AuthResult};
use crate::keys::{
    Ed25519KeyRing, KeyDomain, KeyRings, SharedKeyRing, SigningAlgorithm, SigningStatus,
    check_domains,
};
use crate::secret::SealingKeyRing;
use crate::sign_in::{FirstStep, SignInRules};

/// RFC 6265 §6.1 minimum browser cookie byte limit enforced across browsers.
pub const MAX_BROWSER_COOKIE_BYTES: usize = 4096;

/// Soft warning threshold (512 bytes below [`MAX_BROWSER_COOKIE_BYTES`]) catching tight headroom
/// before larger claims or post-quantum signatures overflow browser cookies.
pub const COOKIE_BUDGET_WARN_BYTES: usize = MAX_BROWSER_COOKIE_BYTES - 512;

/// Raw signature length in bytes for Ed25519 (`EdDSA`).
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// Raw signature length in bytes for FIPS 204 `ML-DSA-44` (future post-quantum profile).
pub const ML_DSA_44_SIGNATURE_BYTES: usize = 2420;

/// Raw signature length in bytes for FIPS 204 `ML-DSA-65` (future post-quantum profile).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

/// Worst-case browser cookie attribute prefix (before the decimal `Max-Age` value) matching
/// `SessionCookie` (`HttpOnly`, `SameSite=Strict`, `Secure`, `Path=/`, `Max-Age=<ttl_secs>`).
pub const ACCESS_COOKIE_ATTRIBUTES: &str = "; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=";

/// Exact browser cookie attributes emitted by `AccessTokenCookie` (`HttpOnly`, `SameSite=Lax`,
/// `Secure`, `Path=/`, session-scoped without `Max-Age` — 40 bytes).
pub const ACCESS_SESSION_COOKIE_ATTRIBUTES: &str = "; HttpOnly; SameSite=Lax; Secure; Path=/";

/// Maximum accepted interactive `client_id` length in bytes.
pub const MAX_WORST_CASE_CLIENT_ID_BYTES: usize = 128;

/// Default `client_id` length (`"oxi-web"`, 9 bytes).
pub const DEFAULT_CLIENT_ID_BYTES: usize = "oxi-web".len();

/// Telegram Mini App `client_id` length (`"oxi-telegram"`, 14 bytes).
pub const TELEGRAM_CLIENT_ID_BYTES: usize = "oxi-telegram".len();

/// Maximum accepted project-defined sign-in way name length in bytes (`own:<way>`).
pub const MAX_WORST_CASE_OWN_WAY_BYTES: usize = 64;

/// Fallback worst-case `kid` length when no key ring entries are available (64 ASCII bytes).
pub const WORST_CASE_KID: &str = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk";

/// Browser `Set-Cookie` attribute profile used for exact cookie byte sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieAttributes {
    /// Session-scoped access-token cookie (`; HttpOnly; SameSite=Lax; Secure; Path=/`).
    AccessSessionLax,
    /// Persistent strict cookie (`; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=<secs>`).
    StrictPersistent { max_age_secs: i64 },
}

/// Unified server configuration for worst-case access-token browser cookie sizing.
///
/// Shared as the single source of truth across `AuthBuilder::build`, `AuthBuilder::preflight`,
/// `AuthRouterState::preflight`, `oxi-auth-server doctor`, and `KeyFile::reload` (`SIGHUP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieBudgetPolicy {
    pub cookie_name: String,
    pub attributes: CookieAttributes,
    pub issuer: String,
    pub audience: String,
    /// Worst-case `amr` values that this server's configured sign-in methods can emit.
    pub amr: Vec<String>,
    /// Scopes emitted on interactive access tokens (`["openid", "profile"]` by default).
    pub scopes: Vec<String>,
    /// Minimum `client_id` length that MUST fit (e.g. `9` for `"oxi-web"`, `14` when Telegram
    /// Mini App `"oxi-telegram"` is configured).
    pub min_client_id_bytes: usize,
    /// Upper ceiling on `client_id` length before clamping to the 4096 B cookie budget.
    pub max_client_id_bytes: usize,
    /// When `true`, worst-case sizing uses `"\"".repeat(len)` to account for JSON backslash
    /// escaping (`\"`, doubling every byte). When `false`, the HTTP intake rejects control chars,
    /// `"` and `\` so JSON serialization adds zero escaping bytes.
    pub allow_json_escaped_client_id: bool,
    /// Whether RFC 9449 DPoP (`cnf.jkt`, 43 base64url chars) can appear on issued tokens.
    pub include_dpop_cnf: bool,
}

impl CookieBudgetPolicy {
    /// Build a policy for interactive access-token browser cookies (`AccessTokenCookie`:
    /// `HttpOnly; SameSite=Lax; Secure; Path=/`) with strict non-escaped `client_id` intake.
    #[must_use]
    pub fn for_access_token_cookie(
        cookie_name: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        amr: Vec<String>,
        has_telegram_bots: bool,
        include_dpop_cnf: bool,
    ) -> Self {
        Self {
            cookie_name: cookie_name.into(),
            attributes: CookieAttributes::AccessSessionLax,
            issuer: issuer.into(),
            audience: audience.into(),
            amr,
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            min_client_id_bytes: if has_telegram_bots {
                TELEGRAM_CLIENT_ID_BYTES
            } else {
                DEFAULT_CLIENT_ID_BYTES
            },
            max_client_id_bytes: MAX_WORST_CASE_CLIENT_ID_BYTES,
            allow_json_escaped_client_id: false,
            include_dpop_cnf,
        }
    }
}

/// Outcome of evaluating a server's worst-case access-token and browser cookie size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieBudgetEvaluation {
    /// Worst-case `Set-Cookie` header length in bytes.
    pub worst_case_cookie_bytes: usize,
    /// Worst-case compact-JWS token length in bytes.
    pub worst_case_token_bytes: usize,
    /// Largest `client_id` byte length in `min_client_id_bytes..=max_client_id_bytes` guaranteed
    /// to fit in `<= MAX_BROWSER_COOKIE_BYTES`, or `None` when even `min_client_id_bytes` overflows.
    pub effective_max_client_id_bytes: Option<usize>,
    /// Algorithm of the tightest key evaluated.
    pub governing_algorithm: SigningAlgorithm,
}

/// Derive the worst-case interactive `amr` claim vector that a server with the given sign-in
/// rules, OAuth providers, Telegram bots, and custom `own:<way>` finders can actually emit.
#[must_use]
pub fn worst_case_amr_for_server(
    rules: &SignInRules,
    longest_oauth_kind_len: Option<usize>,
    has_telegram: bool,
    max_own_way_len: Option<usize>,
) -> Vec<String> {
    let mut amr = if let Some(way_len) = max_own_way_len.filter(|_| rules.is_open(FirstStep::Own)) {
        vec![
            "email_code".to_owned(),
            format!("own:{}", "a".repeat(way_len)),
        ]
    } else {
        let mut first = if rules.is_open(FirstStep::EmailCode) {
            "email_code".to_owned()
        } else if rules.is_open(FirstStep::PhoneCode) {
            "phone_code".to_owned()
        } else if rules.is_open(FirstStep::Passkey) {
            "passkey".to_owned()
        } else {
            "pwd".to_owned()
        };
        if has_telegram && "oauth:telegram".len() > first.len() {
            first = "oauth:telegram".to_owned();
        }
        if let Some(kind_len) = longest_oauth_kind_len {
            let oauth_len = "oauth:".len().saturating_add(kind_len);
            if oauth_len > first.len() {
                first = format!("oauth:{}", "a".repeat(kind_len));
            }
        }
        vec![first]
    };
    // Longest possible second-step proof (`recovery_code` = 13 B > `email_code` 10, `passkey` 7, `totp` 4).
    amr.push("recovery_code".to_owned());
    amr
}

/// Outcome of a single preflight diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightStatus {
    Pass,
    Warn,
    Fail,
}

/// One structured diagnostic check result. Strictly free of secrets and personal data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightCheck {
    pub id: &'static str,
    pub status: PreflightStatus,
    pub code: &'static str,
    pub remediation: String,
}

impl PreflightCheck {
    #[must_use]
    pub fn pass(id: &'static str, code: &'static str) -> Self {
        Self {
            id,
            status: PreflightStatus::Pass,
            code,
            remediation: String::new(),
        }
    }

    #[must_use]
    pub fn warn(id: &'static str, code: &'static str, remediation: impl Into<String>) -> Self {
        Self {
            id,
            status: PreflightStatus::Warn,
            code,
            remediation: remediation.into(),
        }
    }

    #[must_use]
    pub fn fail(id: &'static str, code: &'static str, remediation: impl Into<String>) -> Self {
        Self {
            id,
            status: PreflightStatus::Fail,
            code,
            remediation: remediation.into(),
        }
    }
}

/// Aggregated preflight diagnostic report returned by `AuthBuilder::preflight`,
/// `AuthRouterState::preflight`, and `oxi-auth-server doctor`.
///
/// `ok` is `true` when zero checks have [`PreflightStatus::Fail`] (`Warn` checks do not fail `ok`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightReport {
    pub ok: bool,
    pub checks: Vec<PreflightCheck>,
}

impl Default for PreflightReport {
    fn default() -> Self {
        Self::new()
    }
}

impl PreflightReport {
    #[must_use]
    pub fn new() -> Self {
        Self {
            ok: true,
            checks: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_checks(checks: Vec<PreflightCheck>) -> Self {
        let ok = !checks
            .iter()
            .any(|check| check.status == PreflightStatus::Fail);
        Self { ok, checks }
    }

    pub fn push(&mut self, check: PreflightCheck) {
        if check.status == PreflightStatus::Fail {
            self.ok = false;
        }
        self.checks.push(check);
    }

    pub fn extend(&mut self, checks: impl IntoIterator<Item = PreflightCheck>) {
        for check in checks {
            self.push(check);
        }
    }

    pub fn failures(&self) -> impl Iterator<Item = &PreflightCheck> {
        self.checks
            .iter()
            .filter(|check| check.status == PreflightStatus::Fail)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &PreflightCheck> {
        self.checks
            .iter()
            .filter(|check| check.status == PreflightStatus::Warn)
    }
}

#[derive(Serialize)]
struct JwtHeaderPreview<'a> {
    alg: &'a str,
    typ: &'a str,
    kid: &'a str,
}

/// Worst-case interactive [`AccessTokenSpec`] used to size issued access tokens accurately.
///
/// Uses fixed non-personal placeholder UUIDs, a 128-byte `client_id` (matching the HTTP room
/// ceiling), `2^53 - 1` `membership_ver` (the largest exact JSON integer accepted by
/// `oxi-auth-verify-core` rule J6), a 10-digit year-2100 timestamp, and worst-case
/// multi-factor `scopes`/`amr` lists including a 68-byte `own:<64-char-way>` entry.
#[must_use]
pub fn worst_case_access_token_spec(audience: Option<String>) -> AccessTokenSpec {
    let worst_now = worst_case_timestamp();
    AccessTokenSpec {
        sub: "0197a000-0000-7000-8000-000000000000".to_owned(),
        client_id: "c".repeat(MAX_WORST_CASE_CLIENT_ID_BYTES),
        audience,
        tenant_id: Uuid::from_u128(0x0197_a000_0000_7000_8000_0000_0000_0001),
        place_id: Uuid::from_u128(0x0197_a000_0000_7000_8000_0000_0000_0002),
        principal_kind: PrincipalKind::Interactive,
        sid: Some("0197a000-0000-7000-8000-000000000003".to_owned()),
        membership_ver: Some(9_007_199_254_740_991),
        auth_time: Some(worst_now),
        scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "offline_access".to_owned(),
        ],
        amr: vec![
            "pwd".to_owned(),
            "totp".to_owned(),
            "passkey".to_owned(),
            "email_code".to_owned(),
            format!("own:{}", "a".repeat(MAX_WORST_CASE_OWN_WAY_BYTES)),
        ],
        cnf: None,
    }
}

/// Deterministic 10-digit Unix timestamp (`2100-01-01T00:00:00Z`) for worst-case token sizing.
#[must_use]
pub fn worst_case_timestamp() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(4_102_444_800, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

fn measure_compact_jws_bytes(
    alg: &str,
    kid: &str,
    payload: &AccessTokenPayload<'_>,
    signature_bytes: usize,
) -> AuthResult<usize> {
    let header = JwtHeaderPreview {
        alg,
        typ: ACCESS_TOKEN_TYP,
        kid,
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|err| AuthError::Serialization(err.to_string()))?;
    let header_b64_len = URL_SAFE_NO_PAD.encode(header_json).len();

    let payload_json =
        serde_json::to_vec(payload).map_err(|err| AuthError::Serialization(err.to_string()))?;
    let payload_b64_len = URL_SAFE_NO_PAD.encode(payload_json).len();

    let sig_b64_len = base64url_no_pad_len(signature_bytes);
    Ok(header_b64_len + 1 + payload_b64_len + 1 + sig_b64_len)
}

/// Compute the exact compact-JWS byte length of a worst-case interactive access token for the
/// given `issuer`, `audience`, JWS `alg`, `kid`, and raw signature byte length (`64` for Ed25519,
/// `2420` for `ML-DSA-44`, `3309` for `ML-DSA-65`).
pub fn estimate_access_token_bytes(
    issuer: &str,
    audience: &str,
    alg: &str,
    kid: &str,
    signature_bytes: usize,
) -> AuthResult<usize> {
    let spec = worst_case_access_token_spec(Some(audience.to_owned()));
    let now = worst_case_timestamp();
    let payload = AccessTokenPayload::new(&spec, issuer, audience, now, Duration::hours(1))?;
    measure_compact_jws_bytes(alg, kid, &payload, signature_bytes)
}

/// Compute the exact compact-JWS byte length of a worst-case interactive access token using
/// `policy`, `algorithm`, `kid`, and `client_id_bytes` (with `membership_ver = u64::MAX`,
/// 10-digit year-2100 timestamps, optional `cnf.jkt`, and optional JSON escaping for `client_id`).
pub fn estimate_access_token_bytes_with_policy(
    policy: &CookieBudgetPolicy,
    algorithm: SigningAlgorithm,
    kid: &str,
    client_id_bytes: usize,
) -> AuthResult<usize> {
    let worst_now = worst_case_timestamp();
    let client_id = if policy.allow_json_escaped_client_id {
        "\"".repeat(client_id_bytes)
    } else {
        "c".repeat(client_id_bytes)
    };
    let cnf = policy.include_dpop_cnf.then(|| ConfirmationClaim {
        jkt: "A".repeat(43),
    });
    let spec = AccessTokenSpec {
        sub: "0197a000-0000-7000-8000-000000000000".to_owned(),
        client_id,
        audience: Some(policy.audience.clone()),
        tenant_id: Uuid::from_u128(0x0197_a000_0000_7000_8000_0000_0000_0001),
        place_id: Uuid::from_u128(0x0197_a000_0000_7000_8000_0000_0000_0002),
        principal_kind: PrincipalKind::Interactive,
        sid: Some("0197a000-0000-7000-8000-000000000003".to_owned()),
        membership_ver: Some(u64::MAX),
        auth_time: Some(worst_now),
        scopes: policy.scopes.clone(),
        amr: policy.amr.clone(),
        cnf,
    };
    let payload = AccessTokenPayload::new(
        &spec,
        &policy.issuer,
        &policy.audience,
        worst_now,
        Duration::hours(1),
    )?;
    measure_compact_jws_bytes(
        algorithm.as_jws_alg(),
        kid,
        &payload,
        algorithm.signature_len(),
    )
}

/// Measure total `Set-Cookie` byte length for `token_bytes` under `cookie_name` and `attributes`.
#[must_use]
pub fn measure_cookie_header_bytes(
    cookie_name: &str,
    token_bytes: usize,
    attributes: CookieAttributes,
) -> usize {
    match attributes {
        CookieAttributes::AccessSessionLax => cookie_name
            .len()
            .saturating_add(1)
            .saturating_add(token_bytes)
            .saturating_add(ACCESS_SESSION_COOKIE_ATTRIBUTES.len()),
        CookieAttributes::StrictPersistent { max_age_secs } => {
            measure_access_token_cookie_bytes(cookie_name, token_bytes, max_age_secs)
        }
    }
}

/// Evaluate worst-case access-token and browser cookie sizes across all `(kid, algorithm)` keys
/// that can sign under `policy`, computing the tightest safe `effective_max_client_id_bytes`.
pub fn evaluate_cookie_budget(
    policy: &CookieBudgetPolicy,
    keys: &[(&str, SigningAlgorithm)],
) -> AuthResult<CookieBudgetEvaluation> {
    let fallback = [(WORST_CASE_KID, SigningAlgorithm::EdDsa)];
    let candidates: &[(&str, SigningAlgorithm)] = if keys.is_empty() { &fallback } else { keys };

    let min_cid = policy.min_client_id_bytes;
    let max_cid = policy.max_client_id_bytes.max(min_cid);

    let mut overflow: Option<(usize, usize, SigningAlgorithm)> = None;
    let mut shared_max_cid = max_cid;

    for &(kid, alg) in candidates {
        let min_tok = estimate_access_token_bytes_with_policy(policy, alg, kid, min_cid)?;
        let min_cookie =
            measure_cookie_header_bytes(&policy.cookie_name, min_tok, policy.attributes);
        if min_cookie > MAX_BROWSER_COOKIE_BYTES {
            let replace = overflow.is_none_or(|(prev_bytes, _, _)| min_cookie > prev_bytes);
            if replace {
                overflow = Some((min_cookie, min_tok, alg));
            }
            continue;
        }
        // Binary search largest `cid_len` in `min_cid..=shared_max_cid` fitting in <= 4096 B.
        let mut low = min_cid;
        let mut high = shared_max_cid;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            let tok = estimate_access_token_bytes_with_policy(policy, alg, kid, mid)?;
            let bytes = measure_cookie_header_bytes(&policy.cookie_name, tok, policy.attributes);
            if bytes <= MAX_BROWSER_COOKIE_BYTES {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        shared_max_cid = shared_max_cid.min(low);
    }

    if let Some((worst_cookie, worst_tok, alg)) = overflow {
        return Ok(CookieBudgetEvaluation {
            worst_case_cookie_bytes: worst_cookie,
            worst_case_token_bytes: worst_tok,
            effective_max_client_id_bytes: None,
            governing_algorithm: alg,
        });
    }

    let mut worst_cookie = 0usize;
    let mut worst_tok = 0usize;
    let mut governing_algorithm = candidates[0].1;
    for &(kid, alg) in candidates {
        let tok = estimate_access_token_bytes_with_policy(policy, alg, kid, shared_max_cid)?;
        let bytes = measure_cookie_header_bytes(&policy.cookie_name, tok, policy.attributes);
        if bytes >= worst_cookie {
            worst_cookie = bytes;
            worst_tok = tok;
            governing_algorithm = alg;
        }
    }

    Ok(CookieBudgetEvaluation {
        worst_case_cookie_bytes: worst_cookie,
        worst_case_token_bytes: worst_tok,
        effective_max_client_id_bytes: Some(shared_max_cid),
        governing_algorithm,
    })
}

/// Fail-closed validation of `policy` against `keys`, returning the proven
/// [`CookieBudgetEvaluation`] (with `effective_max_client_id_bytes`) or [`AuthError::InvalidConfig`].
pub fn validate_cookie_budget(
    policy: &CookieBudgetPolicy,
    keys: &[(&str, SigningAlgorithm)],
) -> AuthResult<CookieBudgetEvaluation> {
    let eval = evaluate_cookie_budget(policy, keys)?;
    if eval.effective_max_client_id_bytes.is_none() {
        return Err(AuthError::InvalidConfig(format!(
            "access-token browser cookie worst-case size ({} B for {}) exceeds the \
             {MAX_BROWSER_COOKIE_BYTES}-byte RFC 6265 browser cookie limit; shorten issuer, \
             audience, kid, or cookie name, use EdDSA or compact ML-DSA-44, or disable browser \
             access-token cookie transport to use Authorization: Bearer / DPoP headers",
            eval.worst_case_cookie_bytes,
            eval.governing_algorithm.as_jws_alg()
        )));
    }
    Ok(eval)
}

/// Evaluate `ring`'s active, pending, and staged signing keys against `policy`, failing closed
/// with [`AuthError::InvalidConfig`] when any key would overflow the 4096-byte browser cookie limit.
pub fn validate_ring_cookie_budget(
    ring: &Ed25519KeyRing,
    policy: &CookieBudgetPolicy,
) -> AuthResult<CookieBudgetEvaluation> {
    let owned = ring.signing_and_staged_key_profiles();
    let refs: Vec<(&str, SigningAlgorithm)> = owned
        .iter()
        .map(|(kid, alg)| (kid.as_str(), *alg))
        .collect();
    validate_cookie_budget(policy, &refs)
}

/// Produce a structured [`PreflightCheck`] for `policy` across `keys`, using the single unified
/// worst-case 4096-byte browser cookie formula.
#[must_use]
pub fn check_cookie_budget_with_policy(
    policy: &CookieBudgetPolicy,
    keys: &[(&str, SigningAlgorithm)],
) -> PreflightCheck {
    let eval = match evaluate_cookie_budget(policy, keys) {
        Ok(eval) => eval,
        Err(_) => {
            return PreflightCheck::fail(
                "cookie_budget",
                "cookie_budget_uncomputable",
                "verify issuer, audience, and access_jwt key ring configuration so worst-case browser cookie size can be calculated",
            );
        }
    };
    let alg = eval.governing_algorithm.as_jws_alg();
    match eval.effective_max_client_id_bytes {
        None => PreflightCheck::fail(
            "cookie_budget",
            "cookie_budget_exceeded",
            format!(
                "worst-case browser cookie size is {} B for {alg} (limit {MAX_BROWSER_COOKIE_BYTES} B); \
                 shorten issuer, audience, kid, or cookie name, or disable access-token cookie transport \
                 to keep oversized tokens (such as ML-DSA-65) in Authorization headers",
                eval.worst_case_cookie_bytes
            ),
        ),
        Some(max_cid) if eval.worst_case_cookie_bytes > COOKIE_BUDGET_WARN_BYTES => {
            PreflightCheck::warn(
                "cookie_budget",
                "cookie_budget_tight",
                format!(
                    "worst-case browser cookie size is {} B for {alg} (effective max client_id {max_cid} B, \
                     limit {MAX_BROWSER_COOKIE_BYTES} B); keep issuer, audience, and kid compact or use Authorization headers",
                    eval.worst_case_cookie_bytes
                ),
            )
        }
        Some(_) => PreflightCheck::pass("cookie_budget", "cookie_budget_ok"),
    }
}

/// Produce a structured [`PreflightCheck`] for header-only (`Authorization: Bearer` / `DPoP`)
/// post-quantum tokens against `oxi_auth_verify_core::MAX_TOKEN_BYTES` (8192 B).
#[must_use]
pub fn check_header_token_budget_with_policy(
    policy: &CookieBudgetPolicy,
    keys: &[(&str, SigningAlgorithm)],
) -> PreflightCheck {
    let fallback = [(WORST_CASE_KID, SigningAlgorithm::EdDsa)];
    let candidates: &[(&str, SigningAlgorithm)] = if keys.is_empty() { &fallback } else { keys };
    let mut max_bytes = 0usize;
    let mut governing_alg = candidates[0].1;
    for &(kid, alg) in candidates {
        match estimate_access_token_bytes_with_policy(policy, alg, kid, policy.max_client_id_bytes)
        {
            Ok(bytes) => {
                if bytes >= max_bytes {
                    max_bytes = bytes;
                    governing_alg = alg;
                }
            }
            Err(_) => {
                return PreflightCheck::fail(
                    "cookie_budget",
                    "cookie_budget_uncomputable",
                    "verify issuer, audience, and access_jwt key ring configuration so worst-case access-token size can be calculated",
                );
            }
        }
    }
    if max_bytes > MAX_TOKEN_BYTES {
        return PreflightCheck::fail(
            "cookie_budget",
            "token_size_exceeded",
            format!(
                "worst-case access token size is {max_bytes} B for {} (verifier header limit {MAX_TOKEN_BYTES} B); shorten issuer, audience, or kid",
                governing_alg.as_jws_alg()
            ),
        );
    }
    PreflightCheck::pass("cookie_budget", "cookie_budget_header_only")
}

/// Total `Set-Cookie` byte length for a strict `__Host-` cookie carrying `token_bytes` value bytes
/// with `ttl_secs` `Max-Age`:
/// `<cookie_name>=<token>; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=<ttl_secs>`.
#[must_use]
pub fn measure_access_token_cookie_bytes(
    cookie_name: &str,
    token_bytes: usize,
    ttl_secs: i64,
) -> usize {
    cookie_name
        .len()
        .saturating_add(1)
        .saturating_add(token_bytes)
        .saturating_add(ACCESS_COOKIE_ATTRIBUTES.len())
        .saturating_add(decimal_len(ttl_secs.max(0)))
}

/// Evaluate whether a worst-case access-token cookie fits within the RFC 6265 4096-byte browser
/// cookie limit.
#[must_use]
pub fn check_cookie_budget(cookie_name: &str, token_bytes: usize, ttl_secs: i64) -> PreflightCheck {
    let total_bytes = measure_access_token_cookie_bytes(cookie_name, token_bytes, ttl_secs);
    if total_bytes > MAX_BROWSER_COOKIE_BYTES {
        return PreflightCheck::fail(
            "cookie_budget",
            "cookie_budget_exceeded",
            format!(
                "worst-case browser cookie size is {total_bytes} B (limit {MAX_BROWSER_COOKIE_BYTES} B); \
                 shorten issuer, audience, kid, or cookie name, or keep oversized tokens (such as ML-DSA) \
                 in Authorization headers instead of browser cookies"
            ),
        );
    }
    if total_bytes > COOKIE_BUDGET_WARN_BYTES {
        return PreflightCheck::warn(
            "cookie_budget",
            "cookie_budget_tight",
            format!(
                "worst-case browser cookie size is {total_bytes} B (close to {MAX_BROWSER_COOKIE_BYTES} B limit); \
                 keep issuer, audience, and kid compact or avoid cookie transport for large post-quantum signatures"
            ),
        );
    }
    PreflightCheck::pass("cookie_budget", "cookie_budget_ok")
}

/// Validate access-JWT, ID-JWT, sealing, and refresh key rings (lock health, domain separation,
/// disjoint `kid` namespaces, and presence of a configured active/staged private signing key).
#[must_use]
pub fn check_signing_key_rings(keys: &KeyRings) -> PreflightCheck {
    check_signing_key_rings_parts(keys.access(), keys.id(), keys.sealing(), keys.refresh())
}

/// Validate individual shared key-ring handles (used by both [`KeyRings`] and built router state).
#[must_use]
pub fn check_signing_key_rings_parts(
    access_ring: &SharedKeyRing,
    id_ring: &SharedKeyRing,
    sealing_ring: &Arc<RwLock<SealingKeyRing>>,
    refresh_ring: &Arc<RwLock<SealingKeyRing>>,
) -> PreflightCheck {
    if let Err(err) = check_domains(access_ring, id_ring) {
        let code = match err {
            AuthError::KeyRotationMismatch(_) => "key_domain_kid_collision",
            _ => "key_domain_mismatch",
        };
        return PreflightCheck::fail(
            "signing_key_rings",
            code,
            "ensure access_jwt uses KeyDomain::AccessJwt, id_jwt uses KeyDomain::IdJwt, and their kid sets are strictly disjoint",
        );
    }

    let Ok(access) = access_ring.read() else {
        return PreflightCheck::fail(
            "signing_key_rings",
            "key_ring_lock_poisoned",
            "access signing key ring lock is poisoned; restart the process with a clean key ring",
        );
    };
    let Ok(id) = id_ring.read() else {
        return PreflightCheck::fail(
            "signing_key_rings",
            "key_ring_lock_poisoned",
            "ID signing key ring lock is poisoned; restart the process with a clean key ring",
        );
    };

    if access.domain() != KeyDomain::AccessJwt || id.domain() != KeyDomain::IdJwt {
        return PreflightCheck::fail(
            "signing_key_rings",
            "key_domain_mismatch",
            "configure access_jwt with KeyDomain::AccessJwt and id_jwt with KeyDomain::IdJwt",
        );
    }
    if !access.has_configured_signer() {
        return PreflightCheck::fail(
            "signing_key_rings",
            "missing_active_access_key",
            "configure an active Ed25519 signing key under access_jwt in OXI_AUTH_KEYRING_FILE and reload with SIGHUP",
        );
    }
    if !id.has_configured_signer() {
        return PreflightCheck::fail(
            "signing_key_rings",
            "missing_active_id_key",
            "configure an active Ed25519 signing key under id_jwt in OXI_AUTH_KEYRING_FILE and reload with SIGHUP",
        );
    }

    let Ok(sealing) = sealing_ring.read() else {
        return PreflightCheck::fail(
            "signing_key_rings",
            "sealing_ring_lock_poisoned",
            "sealing key ring lock is poisoned; restart the process with a clean key ring",
        );
    };
    if sealing.active_key_id().is_empty() {
        return PreflightCheck::fail(
            "signing_key_rings",
            "missing_sealing_key",
            "configure an active sealing key under sealing_keys in OXI_AUTH_KEYRING_FILE",
        );
    }

    let Ok(refresh) = refresh_ring.read() else {
        return PreflightCheck::fail(
            "signing_key_rings",
            "refresh_ring_lock_poisoned",
            "refresh key ring lock is poisoned; restart the process with a clean key ring",
        );
    };
    if refresh.active_key_id().is_empty() {
        return PreflightCheck::fail(
            "signing_key_rings",
            "missing_refresh_key",
            "configure an active refresh key under refresh_keys in OXI_AUTH_KEYRING_FILE",
        );
    }

    match (access.signing_status(), id.signing_status()) {
        (SigningStatus::Retired { .. }, _) | (_, SigningStatus::Retired { .. }) => {
            PreflightCheck::warn(
                "signing_key_rings",
                "signing_with_retired_key",
                "a signing ring is currently signing with a retired key; deploy the new active key file within 24 hours",
            )
        }
        (SigningStatus::Waiting { .. }, _) | (_, SigningStatus::Waiting { .. }) => {
            PreflightCheck::warn(
                "signing_key_rings",
                "signing_key_waiting",
                "the newly configured signing key is staged and waiting for the 310 s JWKS propagation window to elapse",
            )
        }
        _ => PreflightCheck::pass("signing_key_rings", "signing_key_rings_valid"),
    }
}

const fn base64url_no_pad_len(raw_bytes: usize) -> usize {
    let full_groups = raw_bytes / 3;
    let rem = raw_bytes % 3;
    let extra = match rem {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full_groups.saturating_mul(4).saturating_add(extra)
}

const fn decimal_len(value: i64) -> usize {
    let mut n = value.unsigned_abs();
    let mut digits = if value < 0 { 2 } else { 1 };
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};

    use super::*;
    use crate::jwt::{Ed25519JwtEngine, JWT_ALG};
    use crate::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyState};
    use crate::ports::SigningKeyMetadata;
    use crate::secret::SealingKeyRing;

    fn test_rings(access_kid: &str, id_kid: &str) -> KeyRings {
        let access = Arc::new(RwLock::new(
            Ed25519KeyRing::generate(access_kid, KeyDomain::AccessJwt).unwrap(),
        ));
        let id = Arc::new(RwLock::new(
            Ed25519KeyRing::generate(id_kid, KeyDomain::IdJwt).unwrap(),
        ));
        let sealing = Arc::new(RwLock::new(SealingKeyRing::generate("seal-1").unwrap()));
        let refresh = Arc::new(RwLock::new(SealingKeyRing::generate("refresh-1").unwrap()));
        KeyRings::new(access, id, sealing, refresh).unwrap()
    }

    #[test]
    fn estimate_access_token_bytes_matches_real_signed_ed25519_jwt_exactly() {
        let rings = test_rings("access-2026-12", "id-2026-12");
        let issuer = "https://auth.example.org";
        let audience = "https://api.example.org";
        let engine = Ed25519JwtEngine::new(
            Arc::clone(rings.access()),
            Arc::clone(rings.id()),
            issuer,
            audience,
        )
        .unwrap();

        let spec = worst_case_access_token_spec(Some(audience.to_owned()));
        assert_eq!(spec.client_id.len(), 128);
        assert!(
            spec.amr
                .iter()
                .any(|entry| entry.len() == 68 && entry.starts_with("own:"))
        );
        let token = engine
            .issue_access_token(&spec, worst_case_timestamp(), Duration::hours(1))
            .unwrap();
        let estimated = estimate_access_token_bytes(
            issuer,
            audience,
            JWT_ALG,
            "access-2026-12",
            ED25519_SIGNATURE_BYTES,
        )
        .unwrap();

        assert_eq!(estimated, token.len());
        let expected_header = format!(
            "__Host-oxi_access={token}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=3600"
        );
        assert_eq!(
            measure_access_token_cookie_bytes("__Host-oxi_access", token.len(), 3600),
            expected_header.len()
        );
        let check = check_cookie_budget("__Host-oxi_access", token.len(), 3600);
        assert_eq!(check.status, PreflightStatus::Pass);
        assert_eq!(check.code, "cookie_budget_ok");
    }

    #[test]
    fn measure_access_token_cookie_bytes_counts_strict_attributes_and_max_age_digits() {
        for ttl_secs in [1, 60, 900, 3600, 604_800, 2_592_000, 31_536_000] {
            let token = "t".repeat(512);
            let rendered = format!(
                "__Host-oxi_refresh={token}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age={ttl_secs}"
            );
            assert_eq!(
                measure_access_token_cookie_bytes("__Host-oxi_refresh", token.len(), ttl_secs),
                rendered.len(),
                "mismatch for ttl_secs={ttl_secs}"
            );
        }

        // Exact boundary checks around COOKIE_BUDGET_WARN_BYTES (3584) and MAX_BROWSER_COOKIE_BYTES (4096).
        let overhead = measure_access_token_cookie_bytes("__Host-oxi_access", 0, 3600);
        assert_eq!(
            check_cookie_budget(
                "__Host-oxi_access",
                COOKIE_BUDGET_WARN_BYTES - overhead,
                3600
            )
            .status,
            PreflightStatus::Pass
        );
        let warn_low = check_cookie_budget(
            "__Host-oxi_access",
            COOKIE_BUDGET_WARN_BYTES - overhead + 1,
            3600,
        );
        assert_eq!(warn_low.status, PreflightStatus::Warn);
        assert_eq!(warn_low.code, "cookie_budget_tight");
        let warn_edge = check_cookie_budget(
            "__Host-oxi_access",
            MAX_BROWSER_COOKIE_BYTES - overhead,
            3600,
        );
        assert_eq!(warn_edge.status, PreflightStatus::Warn);
        assert!(warn_edge.remediation.contains("4096 B"));
        let fail_edge = check_cookie_budget(
            "__Host-oxi_access",
            MAX_BROWSER_COOKIE_BYTES - overhead + 1,
            3600,
        );
        assert_eq!(fail_edge.status, PreflightStatus::Fail);
        assert_eq!(fail_edge.code, "cookie_budget_exceeded");
        assert!(fail_edge.remediation.contains("4097 B"));
    }

    #[test]
    fn cookie_budget_catches_ml_dsa_65_and_worst_case_ml_dsa_44_and_oversized_issuer() {
        let issuer = "https://auth.example.org";
        let audience = "https://api.example.org";

        // ML-DSA-65 (3309 B raw signature -> 4412 B base64url) MUST fail 4096 B cookie budget!
        let mldsa65_token = estimate_access_token_bytes(
            issuer,
            audience,
            "ML-DSA-65",
            "access-pq-65",
            ML_DSA_65_SIGNATURE_BYTES,
        )
        .unwrap();
        let mldsa65_bytes =
            measure_access_token_cookie_bytes("__Host-oxi_access", mldsa65_token, 3600);
        let mldsa65_check = check_cookie_budget("__Host-oxi_access", mldsa65_token, 3600);
        assert_eq!(mldsa65_check.status, PreflightStatus::Fail);
        assert_eq!(mldsa65_check.code, "cookie_budget_exceeded");
        assert!(
            mldsa65_check
                .remediation
                .contains(&format!("{mldsa65_bytes} B"))
        );
        assert!(mldsa65_check.remediation.contains("4096 B"));

        // Worst-case ML-DSA-44 (2420 B raw signature -> 3227 B base64url) with real 128-byte
        // client_id, 68-byte own: AMR, and SameSite=Strict + Max-Age exceeds 4096 B and reports
        // the exact cookie byte size honestly.
        let mldsa44_token = estimate_access_token_bytes(
            issuer,
            audience,
            "ML-DSA-44",
            "access-pq-44",
            ML_DSA_44_SIGNATURE_BYTES,
        )
        .unwrap();
        let mldsa44_bytes =
            measure_access_token_cookie_bytes("__Host-oxi_access", mldsa44_token, 3600);
        let expected_mldsa44_len = format!(
            "__Host-oxi_access={}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=3600",
            "x".repeat(mldsa44_token)
        )
        .len();
        assert_eq!(mldsa44_bytes, expected_mldsa44_len);
        assert!(
            mldsa44_bytes > MAX_BROWSER_COOKIE_BYTES,
            "worst-case ML-DSA-44 interactive token must exceed 4096 B: {mldsa44_bytes}"
        );
        let mldsa44_check = check_cookie_budget("__Host-oxi_access", mldsa44_token, 3600);
        assert_eq!(mldsa44_check.status, PreflightStatus::Fail);
        assert_eq!(mldsa44_check.code, "cookie_budget_exceeded");
        assert!(
            mldsa44_check
                .remediation
                .contains(&format!("{mldsa44_bytes} B"))
        );

        // Standard Ed25519 with absurdly long issuer also fails 4096 B budget without echoing issuer.
        let huge_issuer = format!("https://auth.example.org/{}", "x".repeat(3000));
        let ed_huge = estimate_access_token_bytes(
            &huge_issuer,
            audience,
            JWT_ALG,
            "access-1",
            ED25519_SIGNATURE_BYTES,
        )
        .unwrap();
        let ed_check = check_cookie_budget("__Host-oxi_access", ed_huge, 3600);
        assert_eq!(ed_check.status, PreflightStatus::Fail);
        assert!(!ed_check.remediation.contains(&"x".repeat(32)));
    }

    #[test]
    fn signing_key_rings_check_catches_revoked_signer_and_cross_domain_kid_collision() {
        let rings = test_rings("access-1", "id-1");
        assert_eq!(
            check_signing_key_rings(&rings).status,
            PreflightStatus::Pass
        );

        // Staged unconfirmed signer (as returned by KeyFile::open before follow()) still passes!
        let staged_rings = test_rings("access-staged", "id-staged");
        staged_rings
            .access()
            .write()
            .unwrap()
            .hold_unconfirmed_signer();
        staged_rings.id().write().unwrap().hold_unconfirmed_signer();
        assert_eq!(
            check_signing_key_rings(&staged_rings).status,
            PreflightStatus::Pass
        );

        // Persisted emergency revocation of active access key with no replacement -> Fail!
        let now = worst_case_timestamp();
        let revoked_rings = test_rings("access-revoked", "id-2");
        assert!(
            revoked_rings
                .access()
                .write()
                .unwrap()
                .reconcile_persisted_metadata(&[SigningKeyMetadata {
                    kid: "access-revoked".to_owned(),
                    domain: KeyDomain::AccessJwt,
                    public_x_b64: String::new(),
                    state: KeyState::Revoked,
                    set_generation: 2,
                    created_at: now,
                    promoted_at: None,
                    retired_at: None,
                    revoked_at: Some(now),
                }])
                .is_err()
        );
        let check = check_signing_key_rings(&revoked_rings);
        assert_eq!(check.status, PreflightStatus::Fail);
        assert_eq!(check.code, "missing_active_access_key");

        // Staging a colliding kid on id ring -> Fail with key_domain_kid_collision!
        let collided = test_rings("shared-kid", "id-3");
        let pubkey = Ed25519KeyPair::generate_for_domain("shared-kid", KeyDomain::IdJwt)
            .unwrap()
            .verifying_key();
        collided
            .id()
            .write()
            .unwrap()
            .stage_next_key("shared-kid", pubkey)
            .unwrap();
        let check = check_signing_key_rings(&collided);
        assert_eq!(check.status, PreflightStatus::Fail);
        assert_eq!(check.code, "key_domain_kid_collision");
    }

    #[test]
    fn preflight_report_ok_treats_warn_as_ok_and_fail_as_not_ok() {
        let mut report = PreflightReport::new();
        report.push(PreflightCheck::pass("a", "ok"));
        report.push(PreflightCheck::warn("b", "tight", "headroom is tight"));
        assert!(report.ok);
        assert_eq!(report.warnings().count(), 1);
        assert_eq!(report.failures().count(), 0);

        report.push(PreflightCheck::fail("c", "broken", "fix config"));
        assert!(!report.ok);
        assert_eq!(report.failures().count(), 1);
    }

    #[test]
    fn unified_cookie_budget_validates_mldsa44_headroom_json_escaping_dpop_and_mldsa65() {
        use crate::jwt::{DEFAULT_ACCESS_TOKEN_COOKIE_NAME, format_access_token_cookie};
        use crate::keys::SigningKeyPair;

        let default_rules = SignInRules::default();
        let amr = worst_case_amr_for_server(&default_rules, None, false, None);
        assert_eq!(amr, vec!["email_code", "recovery_code"]);

        // 1. Default realistic ML-DSA-44 configuration fits <= 4096 B and gives a real
        //    effective_max_client_id_bytes where every admitted client_id issues a <= 4096 B cookie.
        let policy = CookieBudgetPolicy::for_access_token_cookie(
            DEFAULT_ACCESS_TOKEN_COOKIE_NAME,
            "https://auth.example.test",
            "oxi-api",
            amr.clone(),
            false,
            false,
        );
        let eval =
            validate_cookie_budget(&policy, &[("access-2026-12", SigningAlgorithm::MlDsa44)])
                .expect("default ML-DSA-44 with compact issuer/audience/kid must fit");
        let max_cid = eval
            .effective_max_client_id_bytes
            .expect("effective_max_client_id_bytes");
        assert!(max_cid >= DEFAULT_CLIENT_ID_BYTES, "max_cid={max_cid}");
        assert!(eval.worst_case_cookie_bytes <= MAX_BROWSER_COOKIE_BYTES);

        // Verify with a real signed ML-DSA-44 token at `client_id.len() == max_cid`!
        let acc_44 = SigningKeyPair::from_seed(
            "access-2026-12",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa44,
            [0x11; 32],
        )
        .unwrap();
        let id_44 = SigningKeyPair::from_seed(
            "id-2026-12",
            KeyDomain::IdJwt,
            SigningAlgorithm::MlDsa44,
            [0x12; 32],
        )
        .unwrap();
        let engine = Ed25519JwtEngine::new(
            Arc::new(RwLock::new(Ed25519KeyRing::new(acc_44))),
            Arc::new(RwLock::new(Ed25519KeyRing::new(id_44))),
            &policy.issuer,
            &policy.audience,
        )
        .unwrap();
        let real_spec = AccessTokenSpec {
            sub: "0197a000-0000-7000-8000-000000000000".to_owned(),
            client_id: "c".repeat(max_cid),
            audience: None,
            tenant_id: Uuid::from_u128(0x0197_a000_0000_7000_8000_0000_0000_0001),
            place_id: Uuid::from_u128(0x0197_a000_0000_7000_8000_0000_0000_0002),
            principal_kind: PrincipalKind::Interactive,
            sid: Some("0197a000-0000-7000-8000-000000000003".to_owned()),
            membership_ver: Some(9_007_199_254_740_991),
            auth_time: Some(worst_case_timestamp()),
            scopes: policy.scopes.clone(),
            amr: policy.amr.clone(),
            cnf: None,
        };
        let signed = engine
            .issue_access_token(&real_spec, worst_case_timestamp(), Duration::hours(1))
            .unwrap();
        let cookie_hdr = format_access_token_cookie(&policy.cookie_name, &signed).unwrap();
        assert!(
            cookie_hdr.len() <= eval.worst_case_cookie_bytes,
            "real cookie ({}) must never exceed conservative u64::MAX estimate ({})",
            cookie_hdr.len(),
            eval.worst_case_cookie_bytes
        );
        assert!(cookie_hdr.len() <= MAX_BROWSER_COOKIE_BYTES);

        // 2. JSON-escaping check: enabling `allow_json_escaped_client_id`
        //    strictly increases payload size because `"` serializes as `\"` (2 bytes per char).
        let mut escaped_policy = policy.clone();
        escaped_policy.allow_json_escaped_client_id = true;
        let plain_len = estimate_access_token_bytes_with_policy(
            &policy,
            SigningAlgorithm::MlDsa44,
            "access-2026-12",
            16,
        )
        .unwrap();
        let escaped_len = estimate_access_token_bytes_with_policy(
            &escaped_policy,
            SigningAlgorithm::MlDsa44,
            "access-2026-12",
            16,
        )
        .unwrap();
        assert!(
            escaped_len > plain_len,
            "escaped client_id ({escaped_len}) must exceed plain ({plain_len})"
        );

        // 3. Oversized issuer, audience, or kid with ML-DSA-44 + cookie fails closed.
        let mut long_issuer = policy.clone();
        long_issuer.issuer =
            "https://auth.very-long-production-subdomain.example.org/tenant".to_owned();
        assert!(matches!(
            validate_cookie_budget(
                &long_issuer,
                &[("access-2026-12", SigningAlgorithm::MlDsa44)]
            ),
            Err(AuthError::InvalidConfig(_))
        ));
        let check = check_cookie_budget_with_policy(
            &long_issuer,
            &[("access-2026-12", SigningAlgorithm::MlDsa44)],
        );
        assert_eq!(check.status, PreflightStatus::Fail);
        assert_eq!(check.code, "cookie_budget_exceeded");

        let long_kid = "k".repeat(64);
        assert!(matches!(
            validate_cookie_budget(&policy, &[(&long_kid, SigningAlgorithm::MlDsa44)]),
            Err(AuthError::InvalidConfig(_))
        ));

        // 4. DPoP `cnf.jkt` (+60 JSON B) pushes ML-DSA-44 browser cookie over 4096 B and fails closed.
        let mut dpop_policy = policy.clone();
        dpop_policy.include_dpop_cnf = true;
        assert!(matches!(
            validate_cookie_budget(
                &dpop_policy,
                &[("access-2026-12", SigningAlgorithm::MlDsa44)]
            ),
            Err(AuthError::InvalidConfig(_))
        ));

        // 5. ML-DSA-65 fails closed for cookie transport, passes header-only check (<= 8192 B).
        assert!(matches!(
            validate_cookie_budget(&policy, &[("access-65", SigningAlgorithm::MlDsa65)]),
            Err(AuthError::InvalidConfig(_))
        ));
        let header_check = check_header_token_budget_with_policy(
            &policy,
            &[("access-65", SigningAlgorithm::MlDsa65)],
        );
        assert_eq!(header_check.status, PreflightStatus::Pass);
        assert_eq!(header_check.code, "cookie_budget_header_only");
    }
}
