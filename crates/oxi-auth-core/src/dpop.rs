//! Opt-in RFC 9449 Demonstration of Proof-of-Possession (DPoP) verifier and RFC 7638 thumbprints.
//!
//! Zero new cryptographic dependencies: verifies `EdDSA` (Ed25519 via `ed25519-dalek` strict
//! verification) and `ES256` (ECDSA P-256 SHA-256 via `aws-lc-rs`), computes canonical RFC 7638
//! JWK thumbprints (`jkt`), enforces `htm`, `htu`, `iat` (±60s), `ath`, and single-use `jti`
//! replay protection via [`AttemptStore`].

use std::collections::BTreeMap;
use std::fmt;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroize;

use crate::error::{AuthError, AuthResult};
use crate::ports::AttemptStore;
use crate::rate_limit::{CountKey, Limit, Taken};
use crate::secret::{ct_eq_str, domain_hash_hex};

/// Required `typ` header value for RFC 9449 DPoP proof JWTs.
pub const DPOP_TYP: &str = "dpop+jwt";

/// Maximum accepted byte length of a `DPoP` HTTP header value.
pub const MAX_DPOP_PROOF_BYTES: usize = 8192;

/// Allowed clock skew around `now` for a DPoP proof `iat` (±60 seconds).
pub const DPOP_MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Retention window (seconds) for single-use `jti` replay markers in [`AttemptStore`].
///
/// Covers `2 * DPOP_MAX_CLOCK_SKEW_SECS + 60` seconds (180 s) to guard against clock drift and
/// second-boundary rounding across the full ±60 s acceptance window.
pub const DPOP_JTI_TTL_SECS: u64 = 180;

const MAX_DPOP_JTI_BYTES: usize = 128;
const DPOP_JTI_HASH_CONTEXT: &str = "oxi-auth.dpop-jti.v1";

/// Private or symmetric JWK members strictly forbidden in a DPoP header `jwk` (RFC 9449 §4.2).
const FORBIDDEN_JWK_PRIVATE_FIELDS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Deployment policy controlling RFC 9449 DPoP sender-constrained access tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DpopMode {
    /// DPoP is turned off: access tokens carry no `cnf` claim and preserve exact v0.2.1 format.
    #[default]
    Disabled,
    /// Clients sending a valid `DPoP` proof on token issuance receive a `cnf.jkt`-bound token
    /// (`token_type: "DPoP"`); clients without `DPoP` keep receiving plain Bearer tokens.
    /// Protected routes require a valid `DPoP` proof whenever the token carries `cnf.jkt`.
    Optional,
    /// Every token issuance and every access-token-authenticated request must present a valid
    /// `DPoP` proof bound to the token's `cnf.jkt`.
    Required,
}

/// RFC 7800 / RFC 9449 §6.1 confirmation claim binding an access token to a client's JWK thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationClaim {
    /// Base64url-encoded SHA-256 RFC 7638 JWK Thumbprint (`jkt`).
    pub jkt: String,
}

impl ConfirmationClaim {
    /// Validate that `jkt` is a canonical 43-character base64url-encoded SHA-256 digest.
    pub fn validate(&self) -> AuthResult<()> {
        if self.jkt.len() != 43 {
            return Err(AuthError::InvalidClaims(
                "cnf.jkt must be a 43-character base64url SHA-256 thumbprint".to_owned(),
            ));
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(self.jkt.as_bytes())
            .map_err(|_| AuthError::InvalidClaims("cnf.jkt is not valid base64url".to_owned()))?;
        if decoded.len() != 32 {
            return Err(AuthError::InvalidClaims(
                "cnf.jkt must decode to 32 bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Inputs for verifying an RFC 9449 DPoP proof header.
///
/// Manual `Debug` redacts `proof` and `expected_access_token`.
#[derive(Clone, Copy)]
pub struct DpopCheck<'a> {
    pub proof: &'a str,
    /// Expected uppercase HTTP method (e.g. `"GET"`, `"POST"`).
    pub expected_method: &'a str,
    /// Expected HTTP target URI without query or fragment (e.g. `"https://auth.example/v1/auth/me"`).
    pub expected_htu: &'a str,
    /// Access token presented on a protected resource request (`Some` requires matching `ath`;
    /// `None` at token issuance endpoints requires `ath` to be absent).
    pub expected_access_token: Option<&'a str>,
    /// Expected RFC 7638 JWK thumbprint from the access token's `cnf.jkt`, when checking a bound token.
    pub expected_jkt: Option<&'a str>,
    pub now: DateTime<Utc>,
}

impl fmt::Debug for DpopCheck<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopCheck")
            .field("proof", &"[REDACTED]")
            .field("expected_method", &self.expected_method)
            .field("expected_htu", &self.expected_htu)
            .field(
                "expected_access_token",
                &self.expected_access_token.map(|_| "[REDACTED]"),
            )
            .field("expected_jkt", &self.expected_jkt)
            .field("now", &self.now)
            .finish()
    }
}

/// Verified claims extracted from an RFC 9449 DPoP proof.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    /// RFC 7638 SHA-256 JWK Thumbprint of the proof's embedded public key.
    pub jkt: String,
    /// Unique proof identifier (`jti`).
    pub jti: String,
    /// Issued-at Unix timestamp (`iat`).
    pub iat: i64,
    /// Verified signature algorithm (`"EdDSA"` or `"ES256"`).
    pub alg: &'static str,
}

impl fmt::Debug for VerifiedDpopProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedDpopProof")
            .field("jkt", &self.jkt)
            .field("jti", &"[REDACTED]")
            .field("iat", &self.iat)
            .field("alg", &self.alg)
            .finish()
    }
}

/// Compute the RFC 9449 §4.2 access token hash `ath = base64url(SHA-256(ASCII(access_token)))`.
#[must_use]
pub fn compute_ath(access_token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()))
}

/// Compute the canonical RFC 7638 SHA-256 JWK thumbprint (`jkt`) for an Ed25519 OKP public key.
#[must_use]
pub fn ed25519_jwk_thumbprint(public_key_bytes: &[u8; 32]) -> String {
    let x = URL_SAFE_NO_PAD.encode(public_key_bytes);
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Compute the canonical RFC 7638 SHA-256 JWK thumbprint (`jkt`) for a P-256 EC public key.
#[must_use]
pub fn p256_jwk_thumbprint(x: &[u8; 32], y: &[u8; 32]) -> String {
    let x_b64 = URL_SAFE_NO_PAD.encode(x);
    let y_b64 = URL_SAFE_NO_PAD.encode(y);
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Canonicalize an HTTP target URI (`htu`) per RFC 9449 §4.3: lowercase scheme & host, strip
/// default port (`:80` / `:443`), preserve exact path, and refuse query, fragment, or userinfo.
pub fn canonicalize_htu(raw: &str) -> AuthResult<String> {
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(AuthError::InvalidDpopProof);
    }
    let url = Url::parse(raw).map_err(|_| AuthError::InvalidDpopProof)?;
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(AuthError::InvalidDpopProof);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::InvalidDpopProof);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AuthError::InvalidDpopProof);
    }
    let host = url.host_str().ok_or(AuthError::InvalidDpopProof)?;
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = url.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(url.path());
    Ok(out)
}

/// Verify an RFC 9449 DPoP proof including signature, header/payload claims, `ath`, optional
/// `expected_jkt`, and single-use `jti` replay protection backed by [`AttemptStore`].
///
/// All cryptographic and claim validations run BEFORE touching `attempts` so forged or mismatched
/// proofs can never poison `jti` replay state.
pub async fn verify_dpop_proof<A: AttemptStore + ?Sized>(
    attempts: &A,
    check: &DpopCheck<'_>,
) -> AuthResult<VerifiedDpopProof> {
    let verified = verify_dpop_proof_stateless(check)?;
    let mut material = format!("{}:{}", verified.jkt, verified.jti);
    let digest = domain_hash_hex(DPOP_JTI_HASH_CONTEXT, material.as_bytes());
    material.zeroize();
    let bucket = format!("dpop_jti:{digest}");
    let limit = Limit {
        max: 1,
        window_secs: Some(DPOP_JTI_TTL_SECS),
    };
    match attempts.take(CountKey::recent(&bucket), limit).await? {
        Taken::Allowed { .. } => Ok(verified),
        Taken::Refused { .. } => Err(AuthError::InvalidDpopProof),
    }
}

/// Perform stateless RFC 9449 cryptographic and claim verification (everything except `jti` replay
/// tracking).
pub fn verify_dpop_proof_stateless(check: &DpopCheck<'_>) -> AuthResult<VerifiedDpopProof> {
    let raw = check.proof;
    if raw.is_empty()
        || raw.len() > MAX_DPOP_PROOF_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(AuthError::InvalidDpopProof);
    }

    let mut parts = raw.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::InvalidDpopProof);
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(AuthError::InvalidDpopProof);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64.as_bytes())
        .map_err(|_| AuthError::InvalidDpopProof)?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| AuthError::InvalidDpopProof)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| AuthError::InvalidDpopProof)?;

    let header = parse_strict_object(&header_bytes)?;
    // RFC 7515 §4.1.11: reject any unsupported `crit` header extensions.
    if header.contains_key("crit") {
        return Err(AuthError::InvalidDpopProof);
    }
    if header.get("typ").and_then(StrictJson::as_str) != Some(DPOP_TYP) {
        return Err(AuthError::InvalidDpopProof);
    }
    let alg = match header.get("alg").and_then(StrictJson::as_str) {
        Some("EdDSA") => "EdDSA",
        Some("ES256") => "ES256",
        _ => return Err(AuthError::InvalidDpopProof),
    };
    let jwk = header
        .get("jwk")
        .and_then(StrictJson::as_object)
        .ok_or(AuthError::InvalidDpopProof)?;
    for forbidden in FORBIDDEN_JWK_PRIVATE_FIELDS {
        if jwk.contains_key(*forbidden) {
            return Err(AuthError::InvalidDpopProof);
        }
    }

    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = raw
        .as_bytes()
        .get(..signing_input_len)
        .ok_or(AuthError::InvalidDpopProof)?;
    let jkt = verify_jwk_signature_and_thumbprint(alg, jwk, signing_input, &sig_bytes)?;

    let payload = parse_strict_object(&payload_bytes)?;
    let jti = payload
        .get("jti")
        .and_then(StrictJson::as_str)
        .ok_or(AuthError::InvalidDpopProof)?;
    if jti.is_empty()
        || jti.len() > MAX_DPOP_JTI_BYTES
        || !jti.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(AuthError::InvalidDpopProof);
    }

    let htm = payload
        .get("htm")
        .and_then(StrictJson::as_str)
        .ok_or(AuthError::InvalidDpopProof)?;
    if check.expected_method.is_empty() || htm != check.expected_method {
        return Err(AuthError::InvalidDpopProof);
    }

    let htu_raw = payload
        .get("htu")
        .and_then(StrictJson::as_str)
        .ok_or(AuthError::InvalidDpopProof)?;
    let actual_htu = canonicalize_htu(htu_raw)?;
    let expected_htu = canonicalize_htu(check.expected_htu)?;
    if actual_htu != expected_htu {
        return Err(AuthError::InvalidDpopProof);
    }

    let iat = payload
        .get("iat")
        .and_then(StrictJson::as_i64)
        .ok_or(AuthError::InvalidDpopProof)?;
    let now_ts = check.now.timestamp();
    let earliest = now_ts.saturating_sub(DPOP_MAX_CLOCK_SKEW_SECS);
    let latest = now_ts.saturating_add(DPOP_MAX_CLOCK_SKEW_SECS);
    if iat < earliest || iat > latest {
        return Err(AuthError::InvalidDpopProof);
    }

    match (check.expected_access_token, payload.get("ath")) {
        (Some(access_token), Some(ath_val)) => {
            let ath = ath_val.as_str().ok_or(AuthError::InvalidDpopProof)?;
            let expected_ath = compute_ath(access_token);
            if !ct_eq_str(ath, &expected_ath) {
                return Err(AuthError::InvalidDpopProof);
            }
        }
        (Some(_), None) | (None, Some(_)) => return Err(AuthError::InvalidDpopProof),
        (None, None) => {}
    }

    if let Some(expected_jkt) = check.expected_jkt
        && !ct_eq_str(&jkt, expected_jkt)
    {
        return Err(AuthError::InvalidDpopProof);
    }

    Ok(VerifiedDpopProof {
        jkt,
        jti: jti.to_owned(),
        iat,
        alg,
    })
}

fn verify_jwk_signature_and_thumbprint(
    alg: &'static str,
    jwk: &BTreeMap<String, StrictJson>,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> AuthResult<String> {
    match alg {
        "EdDSA" => {
            if jwk.get("kty").and_then(StrictJson::as_str) != Some("OKP")
                || jwk.get("crv").and_then(StrictJson::as_str) != Some("Ed25519")
            {
                return Err(AuthError::InvalidDpopProof);
            }
            let x_b64 = jwk
                .get("x")
                .and_then(StrictJson::as_str)
                .ok_or(AuthError::InvalidDpopProof)?;
            let x = decode_fixed_32(x_b64)?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| AuthError::InvalidDpopProof)?;
            let key =
                Ed25519VerifyingKey::from_bytes(&x).map_err(|_| AuthError::InvalidDpopProof)?;
            let signature = Ed25519Signature::from_bytes(&sig_arr);
            key.verify_strict(signing_input, &signature)
                .map_err(|_| AuthError::InvalidDpopProof)?;
            Ok(ed25519_jwk_thumbprint(&x))
        }
        "ES256" => {
            if jwk.get("kty").and_then(StrictJson::as_str) != Some("EC")
                || jwk.get("crv").and_then(StrictJson::as_str) != Some("P-256")
            {
                return Err(AuthError::InvalidDpopProof);
            }
            let x_b64 = jwk
                .get("x")
                .and_then(StrictJson::as_str)
                .ok_or(AuthError::InvalidDpopProof)?;
            let y_b64 = jwk
                .get("y")
                .and_then(StrictJson::as_str)
                .ok_or(AuthError::InvalidDpopProof)?;
            let x = decode_fixed_32(x_b64)?;
            let y = decode_fixed_32(y_b64)?;
            if sig_bytes.len() != 64 {
                return Err(AuthError::InvalidDpopProof);
            }
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(&x);
            sec1[33..65].copy_from_slice(&y);
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1);
            verifier
                .verify(signing_input, sig_bytes)
                .map_err(|_| AuthError::InvalidDpopProof)?;
            Ok(p256_jwk_thumbprint(&x, &y))
        }
        _ => Err(AuthError::InvalidDpopProof),
    }
}

fn decode_fixed_32(b64: &str) -> AuthResult<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.as_bytes())
        .map_err(|_| AuthError::InvalidDpopProof)?;
    bytes.try_into().map_err(|_| AuthError::InvalidDpopProof)
}

/// JSON DOM that rejects duplicate object keys at every nesting depth (RFC 7515 §4 / RFC 8725).
enum StrictJson {
    Null,
    Bool,
    Int(i64),
    Float,
    Str(String),
    Array,
    Object(BTreeMap<String, Self>),
}

impl StrictJson {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid JSON value without duplicate object keys")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson::Null)
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(StrictJson::Bool)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJson::Int(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(StrictJson::Int)
                    .map_err(|_| E::custom("integer out of range"))
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(StrictJson::Float)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJson::Str(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJson::Str(v))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictJson>()?.is_some() {}
                Ok(StrictJson::Array)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, StrictJson>()? {
                    if entries.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                }
                Ok(StrictJson::Object(entries))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

fn parse_strict_object(bytes: &[u8]) -> AuthResult<BTreeMap<String, StrictJson>> {
    match serde_json::from_slice::<StrictJson>(bytes).map_err(|_| AuthError::InvalidDpopProof)? {
        StrictJson::Object(map) => Ok(map),
        _ => Err(AuthError::InvalidDpopProof),
    }
}
