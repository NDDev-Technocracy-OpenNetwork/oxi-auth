//! Telegram: one number per person, however they sign in, and Mini App launch data.
//!
//! On a website Telegram is an ordinary OIDC provider ([`OAuthProviderKind::Telegram`]). Launch data
//! of a Mini App is not a token, so it is checked here. Both ways end in the same external identity:
//! the issuer of the environment and the [`TelegramUserId`].
//!
//! [`OAuthProviderKind::Telegram`]: super::OAuthProviderKind::Telegram

use std::fmt;

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::{AuthError, AuthResult};
use crate::secret::{SecretString, ct_eq_bytes, domain_hash_hex};

const TELEGRAM_REPLAY_CONTEXT: &str = "oxi-auth.telegram-assertion.v2";
const MAX_TELEGRAM_INIT_DATA_BYTES: usize = 8192;
const MAX_TELEGRAM_FUTURE_SKEW_SECS: i64 = 60;

/// Official Telegram Production Bot API third-party Ed25519 public key (hex, 32 bytes).
/// Reference: <https://core.telegram.org/bots/webapps#validating-data-for-third-party-use>
const TELEGRAM_PROD_ED25519_PUBKEY_HEX: &str =
    "e7bf03a2fa4602af4580703d88dda5bb59f32ed8b02a56c187fe7d34caed242d";
/// Official Telegram Test Bot API third-party Ed25519 public key (hex, 32 bytes).
const TELEGRAM_TEST_ED25519_PUBKEY_HEX: &str =
    "40055058a4ee38156a06562e52eece92a771bcd8346a8c4615cb7376eddf72ec";

/// Issuer of Telegram's OIDC provider and of every identity from its production servers.
pub const TELEGRAM_ISSUER: &str = "https://oauth.telegram.org";
/// Issuer of identities from the test servers. Telegram has no such address: the test servers count
/// people on their own, so number 42 there is another person and must never open the account of 42.
const TELEGRAM_TEST_ISSUER: &str = "https://oauth.telegram.org/test";

/// Servers a bot lives on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramEnvironment {
    #[default]
    Production,
    Test,
}

impl TelegramEnvironment {
    /// Issuer to store with the number of a person.
    pub fn issuer(self) -> &'static str {
        match self {
            Self::Production => TELEGRAM_ISSUER,
            Self::Test => TELEGRAM_TEST_ISSUER,
        }
    }
}

/// Number of a person at Telegram, the same for every bot, for Mini Apps and for websites.
///
/// It is not the `sub` of Telegram's ID token: that one is another number, and every bot sees its
/// own. Mini App data has no `sub` at all, so only this number joins the two ways to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TelegramUserId(u64);

impl TelegramUserId {
    /// Telegram promises at most 52 significant bits. A longer number is something else, for
    /// example a `sub`.
    const LIMIT: u64 = 1 << 52;

    pub fn new(raw: u64) -> Option<Self> {
        (1..Self::LIMIT).contains(&raw).then_some(Self(raw))
    }
}

impl std::fmt::Display for TelegramUserId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<'de> Deserialize<'de> for TelegramUserId {
    /// The documentation shows a number, living ID tokens carry a string. The string must be
    /// written the only way a number is written, so that nobody gets a second spelling.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Number(u64),
            Text(String),
        }

        let number = match Raw::deserialize(deserializer)? {
            Raw::Number(number) => Some(number),
            Raw::Text(text) => text.parse().ok().filter(|n: &u64| n.to_string() == text),
        };
        number
            .and_then(Self::new)
            .ok_or_else(|| serde::de::Error::custom("not a Telegram user number"))
    }
}

/// Person proven by Mini App launch data.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedTelegramUser {
    pub user_id: TelegramUserId,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub username: Option<String>,
    pub auth_date: i64,
    /// Marker of this launch for the replay store.
    pub assertion_digest: String,
    /// How long the same data would still pass, and so how long the marker has to live.
    pub replay_window_secs: u64,
}

impl fmt::Debug for VerifiedTelegramUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedTelegramUser")
            .field("auth_date", &self.auth_date)
            .field("replay_window_secs", &self.replay_window_secs)
            .finish_non_exhaustive()
    }
}

/// Strictly parse Telegram Mini App `initData` query string:
/// - Bounded UTF-8 size (`<= 8192` bytes)
/// - Rejects duplicate decoded keys (preventing parameter overwrite flaws)
/// - Rejects empty or malformed pairs / ambiguous delimiters (`\n`, `\r`, `\0`)
pub fn parse_strict_telegram_init_data(init_data: &str) -> AuthResult<BTreeMap<String, String>> {
    if init_data.is_empty() || init_data.len() > MAX_TELEGRAM_INIT_DATA_BYTES {
        return Err(AuthError::TelegramAuthFailed(
            "initData is empty or exceeds maximum length".to_owned(),
        ));
    }
    if init_data
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    {
        return Err(AuthError::TelegramAuthFailed(
            "initData contains forbidden control characters".to_owned(),
        ));
    }

    let mut pairs = BTreeMap::new();
    for raw_pair in init_data.split('&') {
        if raw_pair.is_empty() {
            return Err(AuthError::TelegramAuthFailed(
                "initData contains empty query parameter".to_owned(),
            ));
        }
        let (raw_k, raw_v) = raw_pair.split_once('=').ok_or_else(|| {
            AuthError::TelegramAuthFailed("initData parameter missing '='".to_owned())
        })?;
        let key = percent_decode_strict(raw_k)?;
        let val = percent_decode_strict(raw_v)?;
        if key.is_empty()
            || key
                .bytes()
                .any(|b| matches!(b, b'=' | b'\n' | b'\r' | b'\0'))
        {
            return Err(AuthError::TelegramAuthFailed(
                "invalid initData key".to_owned(),
            ));
        }
        if val.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
            return Err(AuthError::TelegramAuthFailed(
                "initData value contains ambiguous delimiter".to_owned(),
            ));
        }
        if pairs.insert(key, val).is_some() {
            return Err(AuthError::TelegramAuthFailed(
                "duplicate key in Telegram initData rejected".to_owned(),
            ));
        }
    }
    Ok(pairs)
}

/// Verify Telegram Mini App `initData` using Bot-Token HMAC (`WebAppData` as HMAC key,
/// `bot_token` as message, sorted fields excluding ONLY `hash`).
pub fn verify_telegram_miniapp_hmac(
    init_data: &str,
    bot_token: &SecretString,
    bot_id: &str,
    max_age_secs: i64,
    now: DateTime<Utc>,
) -> AuthResult<VerifiedTelegramUser> {
    if bot_id.trim().is_empty() || !bot_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::InvalidConfig(
            "telegram bot_id must be a non-empty numeric string".to_owned(),
        ));
    }
    if bot_token.is_empty() {
        return Err(AuthError::InvalidConfig(
            "telegram bot_token must not be empty".to_owned(),
        ));
    }
    let pairs = parse_strict_telegram_init_data(init_data)?;
    let provided_hash = pairs
        .get("hash")
        .ok_or_else(|| AuthError::TelegramAuthFailed("missing hash field".to_owned()))?;
    let auth_date = parse_auth_date(&pairs)?;
    validate_telegram_freshness(auth_date, max_age_secs, now)?;

    let data_check_string = data_check_string(&pairs, &["hash"]);

    let mut secret_mac = Hmac::<Sha256>::new_from_slice(b"WebAppData")
        .map_err(|e| AuthError::TelegramAuthFailed(format!("secret hmac init failed: {e}")))?;
    secret_mac.update(bot_token.expose_secret().as_bytes());
    let mut secret_key = secret_mac.finalize().into_bytes();
    let data_mac = Hmac::<Sha256>::new_from_slice(&secret_key);
    secret_key.as_mut_slice().zeroize();
    let mut data_mac = data_mac
        .map_err(|e| AuthError::TelegramAuthFailed(format!("data hmac init failed: {e}")))?;
    data_mac.update(data_check_string.as_bytes());
    let expected = data_mac.finalize().into_bytes();

    let provided = hex::decode(provided_hash.trim())
        .map_err(|_| AuthError::TelegramAuthFailed("invalid hex hash".to_owned()))?;
    if !ct_eq_bytes(expected.as_slice(), &provided) {
        return Err(AuthError::TelegramAuthFailed(
            "telegram Mini App HMAC signature mismatch".to_owned(),
        ));
    }

    verified_user(&pairs, bot_id, auth_date, max_age_secs, now)
}

/// Verify Telegram Mini App `initData` for third-party use via Ed25519 signature.
///
/// Prefixes `<bot_id>:WebAppData\n` + sorted fields excluding BOTH `hash` and `signature`,
/// strictly verifies the base64url Ed25519 signature against `pinned_public_key` (NEVER
/// silently downgrading to HMAC).
pub fn verify_telegram_miniapp_ed25519(
    init_data: &str,
    bot_id: &str,
    pinned_public_key: &VerifyingKey,
    max_age_secs: i64,
    now: DateTime<Utc>,
) -> AuthResult<VerifiedTelegramUser> {
    if bot_id.trim().is_empty() || !bot_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::InvalidConfig(
            "telegram bot_id must be a non-empty numeric string".to_owned(),
        ));
    }
    if pinned_public_key.is_weak() {
        return Err(AuthError::InvalidConfig(
            "weak Telegram Ed25519 public key rejected".to_owned(),
        ));
    }

    let pairs = parse_strict_telegram_init_data(init_data)?;
    let sig_b64 = pairs.get("signature").ok_or_else(|| {
        AuthError::TelegramAuthFailed("missing Ed25519 signature field".to_owned())
    })?;
    let auth_date = parse_auth_date(&pairs)?;
    validate_telegram_freshness(auth_date, max_age_secs, now)?;

    let sorted_fields = data_check_string(&pairs, &["hash", "signature"]);
    let data_check_string = format!("{bot_id}:WebAppData\n{sorted_fields}");

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.trim())
        .map_err(|_| AuthError::TelegramAuthFailed("invalid base64url signature".to_owned()))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        AuthError::TelegramAuthFailed("Ed25519 signature must be 64 bytes".to_owned())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    pinned_public_key
        .verify_strict(data_check_string.as_bytes(), &signature)
        .map_err(|_| {
            AuthError::TelegramAuthFailed("telegram Mini App Ed25519 signature mismatch".to_owned())
        })?;

    verified_user(&pairs, bot_id, auth_date, max_age_secs, now)
}

/// Read the person from verified data and mark the launch.
///
/// The marker covers what is signed and not the signatures: `hash` may be written in capitals, and
/// the same launch carries both a `hash` and a `signature`. A marker of either would let one launch
/// in twice.
fn verified_user(
    pairs: &BTreeMap<String, String>,
    bot_id: &str,
    auth_date: i64,
    max_age_secs: i64,
    now: DateTime<Utc>,
) -> AuthResult<VerifiedTelegramUser> {
    let user = extract_miniapp_user(pairs)?;
    let signed = data_check_string(pairs, &["hash", "signature"]);
    let last_valid_second = auth_date.saturating_add(max_age_secs);
    let window = last_valid_second
        .saturating_sub(now.timestamp())
        .saturating_add(1);
    Ok(VerifiedTelegramUser {
        user_id: user.id,
        first_name: user.first_name,
        last_name: user.last_name,
        username: user.username,
        auth_date,
        assertion_digest: domain_hash_hex(
            TELEGRAM_REPLAY_CONTEXT,
            format!("{bot_id}\n{signed}").as_bytes(),
        ),
        replay_window_secs: u64::try_from(window).unwrap_or(1).max(1),
    })
}

/// Fields sorted by name, one per line, without the `unsigned` ones.
fn data_check_string(pairs: &BTreeMap<String, String>, unsigned: &[&str]) -> String {
    pairs
        .iter()
        .filter(|(key, _)| !unsigned.contains(&key.as_str()))
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Resolve the pinned official Telegram Ed25519 verifying key for `env`.
pub fn telegram_pinned_ed25519_key(env: TelegramEnvironment) -> AuthResult<VerifyingKey> {
    let hex_str = match env {
        TelegramEnvironment::Production => TELEGRAM_PROD_ED25519_PUBKEY_HEX,
        TelegramEnvironment::Test => TELEGRAM_TEST_ED25519_PUBKEY_HEX,
    };
    let bytes = hex::decode(hex_str)
        .map_err(|_| AuthError::InvalidConfig("invalid pinned telegram pubkey hex".to_owned()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| AuthError::InvalidConfig("invalid pinned telegram pubkey len".to_owned()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| AuthError::InvalidConfig("invalid pinned telegram Ed25519 key".to_owned()))
}

#[derive(Deserialize)]
struct MiniAppUserJson {
    id: TelegramUserId,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

fn extract_miniapp_user(pairs: &BTreeMap<String, String>) -> AuthResult<MiniAppUserJson> {
    let raw_user = pairs
        .get("user")
        .ok_or_else(|| AuthError::TelegramAuthFailed("missing user JSON in initData".to_owned()))?;
    serde_json::from_str(raw_user)
        .map_err(|_| AuthError::TelegramAuthFailed("invalid user JSON in initData".to_owned()))
}

fn parse_auth_date(pairs: &BTreeMap<String, String>) -> AuthResult<i64> {
    let raw = pairs
        .get("auth_date")
        .ok_or_else(|| AuthError::TelegramAuthFailed("missing auth_date".to_owned()))?;
    raw.parse::<i64>()
        .map_err(|_| AuthError::TelegramAuthFailed("invalid auth_date integer".to_owned()))
}

fn validate_telegram_freshness(
    auth_date: i64,
    max_age_secs: i64,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if max_age_secs <= 0 || max_age_secs > 86_400 {
        return Err(AuthError::InvalidConfig(
            "telegram max_age_secs must be in 1..=86400".to_owned(),
        ));
    }
    if auth_date <= 0 {
        return Err(AuthError::TelegramAuthFailed(
            "telegram auth_date must be positive".to_owned(),
        ));
    }
    let now_s = now.timestamp();
    if auth_date > now_s.saturating_add(MAX_TELEGRAM_FUTURE_SKEW_SECS) {
        return Err(AuthError::TelegramAuthFailed(
            "telegram auth_date is in the future beyond allowed skew".to_owned(),
        ));
    }
    if now_s.saturating_sub(auth_date) > max_age_secs {
        return Err(AuthError::TelegramAuthFailed(
            "telegram auth_date expired".to_owned(),
        ));
    }
    Ok(())
}

fn percent_decode_strict(input: &str) -> AuthResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' => {
                if idx + 2 >= bytes.len() {
                    return Err(AuthError::TelegramAuthFailed(
                        "truncated percent-encoding in initData".to_owned(),
                    ));
                }
                let hi = hex_nibble(bytes[idx + 1])?;
                let lo = hex_nibble(bytes[idx + 2])?;
                out.push((hi << 4) | lo);
                idx += 3;
            }
            b => {
                out.push(b);
                idx += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        AuthError::TelegramAuthFailed("non-UTF-8 byte sequence in initData".to_owned())
    })
}

fn hex_nibble(b: u8) -> AuthResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AuthError::TelegramAuthFailed(
            "invalid hex escape in initData".to_owned(),
        )),
    }
}
