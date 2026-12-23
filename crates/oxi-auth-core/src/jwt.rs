//! Signs the tokens of the module and checks them with the shared verifier of oxi-auth-verify.

use std::sync::{Arc, RwLock, RwLockReadGuard};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use oxi_auth_verify_core::{
    ACCESS_TOKEN_TYP, AccessPolicy, AccessToken, MAX_TOKEN_BYTES, PrincipalKind, Reason,
    verify_access_token, verify_signed,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use crate::claims::{
    AccessTokenPayload, AccessTokenSpec, IdTokenClaims, IdTokenSpec, MfaEnrollmentClaims,
    MfaEnrollmentSpec,
};
use crate::dpop::ConfirmationClaim;
use crate::error::{AuthError, AuthResult};
use crate::keys::{
    Ed25519KeyRing, PublicSigningKey, SigningAlgorithm, SigningKeyPair, check_domains,
};
pub use crate::preflight::MAX_BROWSER_COOKIE_BYTES;
use crate::preflight::{CookieBudgetEvaluation, CookieBudgetPolicy, validate_ring_cookie_budget};

/// Default JWS algorithm name (`EdDSA`, Ed25519). Verifiers accept both `EdDSA` and `Ed25519`.
pub const JWT_ALG: &str = "EdDSA";
/// JWS algorithm name for FIPS 204 ML-DSA-44 (RFC 9964).
pub const ML_DSA_44_ALG: &str = "ML-DSA-44";
/// JWS algorithm name for FIPS 204 ML-DSA-65 (RFC 9964).
pub const ML_DSA_65_ALG: &str = "ML-DSA-65";
/// `typ` of ID tokens.
pub const ID_TOKEN_TYP: &str = "JWT";
/// `typ` of tokens that only allow enrolling a second factor.
pub const MFA_ENROLLMENT_TOKEN_TYP: &str = "mfa-enroll+jwt";
/// Canonical `__Host-` cookie name when access tokens are transported in browser cookies.
pub const DEFAULT_ACCESS_TOKEN_COOKIE_NAME: &str = "__Host-oxi_access";
/// Standard security attributes for an access-token browser cookie.
pub const ACCESS_TOKEN_COOKIE_ATTRIBUTES: &str = "; HttpOnly; Secure; SameSite=Lax; Path=/";

/// Public Ed25519 key in a JWK Set (RFC 8037).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct OkpJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub key_ops: Vec<String>,
    pub kid: String,
    pub x: String,
}

/// Public ML-DSA key in a JWK Set (RFC 9964 Algorithm Key Pair, `kty = "AKP"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct AkpJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub key_ops: Vec<String>,
    pub kid: String,
    #[serde(rename = "pub")]
    pub pub_key: String,
}

/// Public signing key entry in a [`JwkSet`]: RFC 8037 Ed25519 (`OKP`) or RFC 9964 ML-DSA (`AKP`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(untagged)]
pub enum PublicJwk {
    Okp(OkpJwk),
    Akp(AkpJwk),
}

impl PublicJwk {
    #[must_use]
    pub fn kid(&self) -> &str {
        match self {
            Self::Okp(jwk) => &jwk.kid,
            Self::Akp(jwk) => &jwk.kid,
        }
    }

    #[must_use]
    pub fn alg(&self) -> &str {
        match self {
            Self::Okp(jwk) => &jwk.alg,
            Self::Akp(jwk) => &jwk.alg,
        }
    }

    #[must_use]
    pub fn kty(&self) -> &str {
        match self {
            Self::Okp(jwk) => &jwk.kty,
            Self::Akp(jwk) => &jwk.kty,
        }
    }

    #[must_use]
    pub const fn as_okp(&self) -> Option<&OkpJwk> {
        match self {
            Self::Okp(jwk) => Some(jwk),
            Self::Akp(_) => None,
        }
    }

    #[must_use]
    pub const fn as_akp(&self) -> Option<&AkpJwk> {
        match self {
            Self::Okp(_) => None,
            Self::Akp(jwk) => Some(jwk),
        }
    }
}

/// Published public keys of one kind of tokens (supports simultaneous `EdDSA`, `ML-DSA-44`, and
/// `ML-DSA-65` keys during zero-downtime algorithm rotation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct JwkSet {
    pub keys: Vec<PublicJwk>,
}

/// Rejects signing algorithms whose signed access tokens cannot fit inside the 4096-byte browser
/// cookie limit (`ML-DSA-65` signatures alone exceed 4400 base64url bytes).
///
/// `ML-DSA-65` remains fully permitted when access tokens are carried solely in
/// `Authorization: Bearer` or `DPoP` headers without browser cookie transport.
pub fn validate_browser_cookie_algorithm(algorithm: SigningAlgorithm) -> AuthResult<()> {
    if algorithm.fits_browser_cookie() {
        return Ok(());
    }
    Err(AuthError::InvalidConfig(format!(
        "access-token signing algorithm {} exceeds the {MAX_BROWSER_COOKIE_BYTES}-byte browser \
         cookie budget; use ML-DSA-44 or EdDSA for browser cookie transport, or disable browser \
         cookie transport to use ML-DSA-65 with Authorization: Bearer / DPoP headers",
        algorithm.as_jws_alg()
    )))
}

/// Checks that an access key ring has no active or pending `ML-DSA-65` signing key when browser
/// access-token cookie transport is enabled.
pub fn validate_access_ring_for_cookie_transport(
    ring: &Ed25519KeyRing,
    browser_cookie_transport: bool,
) -> AuthResult<()> {
    if !browser_cookie_transport {
        return Ok(());
    }
    for algorithm in ring.configured_algorithms() {
        validate_browser_cookie_algorithm(algorithm)?;
    }
    Ok(())
}

/// Unified fail-closed validation of an access key ring against the full worst-case 4096-byte
/// browser cookie budget (`cookie_name`, `issuer`, `audience`, `kid`, `algorithm`, `amr`,
/// `membership_ver = u64::MAX`, optional `cnf.jkt`, and `client_id` bounds).
pub fn validate_access_ring_cookie_budget(
    ring: &Ed25519KeyRing,
    policy: &CookieBudgetPolicy,
) -> AuthResult<CookieBudgetEvaluation> {
    validate_ring_cookie_budget(ring, policy)
}

/// Formats `<cookie_name>=<access_token>; HttpOnly; Secure; SameSite=Lax; Path=/` and fails closed
/// with [`AuthError::InvalidConfig`] if the serialized cookie exceeds [`MAX_BROWSER_COOKIE_BYTES`].
pub fn format_access_token_cookie(cookie_name: &str, access_token: &str) -> AuthResult<String> {
    if cookie_name.is_empty()
        || !cookie_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(AuthError::InvalidConfig(
            "access token cookie name must be non-empty ASCII [A-Za-z0-9_-]".to_owned(),
        ));
    }
    if access_token.is_empty()
        || !access_token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\'))
    {
        return Err(AuthError::InvalidConfig(
            "access token contains characters forbidden in RFC 6265 cookies".to_owned(),
        ));
    }
    let header = format!("{cookie_name}={access_token}{ACCESS_TOKEN_COOKIE_ATTRIBUTES}");
    if header.len() > MAX_BROWSER_COOKIE_BYTES {
        return Err(AuthError::InvalidConfig(format!(
            "access token browser cookie ({} bytes) exceeds the {MAX_BROWSER_COOKIE_BYTES}-byte limit",
            header.len()
        )));
    }
    Ok(header)
}

/// Header of every token of the module.
#[derive(Serialize)]
struct Header<'a> {
    alg: &'static str,
    typ: &'a str,
    kid: &'a str,
}

/// Issues the tokens of one issuer and checks them.
///
/// Access tokens and ID tokens are signed with different keys. The issuer and the audience of the
/// module's own API live here, so issuing and checking cannot disagree about them.
#[derive(Debug, Clone)]
pub struct Ed25519JwtEngine {
    access_key_ring: Arc<RwLock<Ed25519KeyRing>>,
    id_key_ring: Arc<RwLock<Ed25519KeyRing>>,
    issuer: String,
    audience: String,
    policy: Arc<AccessPolicy>,
}

impl Ed25519JwtEngine {
    /// Refuses key rings of the wrong domain and a `kid` that both of them use.
    pub fn new(
        access_key_ring: Arc<RwLock<Ed25519KeyRing>>,
        id_key_ring: Arc<RwLock<Ed25519KeyRing>>,
        issuer: &str,
        audience: &str,
    ) -> AuthResult<Self> {
        check_domains(&access_key_ring, &id_key_ring)?;
        // Interactive people and M2M services are the two principal kinds of this server.
        let kinds = [PrincipalKind::Interactive, PrincipalKind::Service];
        let policy = AccessPolicy::new(issuer, audience, &kinds)
            .map_err(|error| AuthError::InvalidConfig(error.to_string()))?;
        Ok(Self {
            access_key_ring,
            id_key_ring,
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            policy: Arc::new(policy),
        })
    }

    pub fn access_key_ring(&self) -> &Arc<RwLock<Ed25519KeyRing>> {
        &self.access_key_ring
    }

    /// The rules the module checks its own access tokens by.
    pub fn access_policy(&self) -> &Arc<AccessPolicy> {
        &self.policy
    }

    pub fn id_key_ring(&self) -> &Arc<RwLock<Ed25519KeyRing>> {
        &self.id_key_ring
    }

    /// Value of `iss` in every token.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Value of `aud` in the access tokens for the module's own API.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Issues an access token.
    ///
    /// The token is checked before it leaves: one that breaks the contract, for example because
    /// it is longer than 8192 bytes, would be refused by every verifier.
    pub fn issue_access_token(
        &self,
        spec: &AccessTokenSpec,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> AuthResult<String> {
        let audience = spec.audience.as_deref().unwrap_or(&self.audience);
        let payload = AccessTokenPayload::new(spec, &self.issuer, audience, now, ttl)?;
        let ring = read(&self.access_key_ring)?;
        let signer = ring.active_signing_key()?;
        let token = sign(signer, ACCESS_TOKEN_TYP, &payload)?;

        let policy = AccessPolicy::new(&self.issuer, audience, &[spec.principal_kind])
            .map_err(|error| AuthError::InvalidConfig(error.to_string()))?;
        let signer_key = signer.verifier_public_key();
        verify_access_token(
            token.as_bytes(),
            &policy,
            |_: &str| signer_key.clone(),
            now.timestamp(),
        )
        .map_err(|refused| cannot_issue(refused.reason()))?;
        Ok(token)
    }

    /// Issues an ID token.
    pub fn issue_id_token(
        &self,
        spec: IdTokenSpec,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> AuthResult<String> {
        let claims = IdTokenClaims::new(spec, &self.issuer, now, ttl)?;
        let ring = read(&self.id_key_ring)?;
        sign(ring.active_signing_key()?, ID_TOKEN_TYP, &claims)
    }

    /// Issues a token that only allows enrolling a second factor.
    pub fn issue_mfa_enrollment_token(
        &self,
        spec: MfaEnrollmentSpec,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> AuthResult<String> {
        let claims = MfaEnrollmentClaims::new(spec, &self.issuer, &self.audience, now, ttl)?;
        let ring = read(&self.access_key_ring)?;
        sign(
            ring.active_signing_key()?,
            MFA_ENROLLMENT_TOKEN_TYP,
            &claims,
        )
    }

    /// Checks an access token for the module's own API against the whole contract.
    pub fn verify_access_token(&self, token: &str, now: DateTime<Utc>) -> AuthResult<AccessToken> {
        let ring = read(&self.access_key_ring)?;
        let key = |kid: &str| ring.public_key(kid);
        verify_access_token(token.as_bytes(), &self.policy, key, now.timestamp())
            .map_err(AuthError::from)
    }

    /// Checks an access token via `oxi-auth-verify-core` and returns its verified claims
    /// together with any RFC 9449 `cnf.jkt` confirmation claim parsed by it.
    pub fn verify_access_token_with_cnf(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<(AccessToken, Option<ConfirmationClaim>)> {
        let claims = self.verify_access_token(token, now)?;
        let cnf = claims.cnf_jkt.clone().map(|jkt| ConfirmationClaim { jkt });
        Ok((claims, cnf))
    }

    /// Checks an ID token for the application `client_id`.
    pub fn verify_id_token(
        &self,
        token: &str,
        client_id: &str,
        nonce: Option<&str>,
        now: DateTime<Utc>,
    ) -> AuthResult<IdTokenClaims> {
        let claims: IdTokenClaims = open(token, ID_TOKEN_TYP, &self.id_key_ring)?;
        claims.check(&self.issuer, client_id, nonce, now)?;
        Ok(claims)
    }

    /// Checks a token for enrolling a second factor.
    pub fn verify_mfa_enrollment_token(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<MfaEnrollmentClaims> {
        let claims: MfaEnrollmentClaims =
            open(token, MFA_ENROLLMENT_TOKEN_TYP, &self.access_key_ring)?;
        claims.check(&self.issuer, &self.audience, now)?;
        Ok(claims)
    }

    /// Public keys for checking access tokens: the next, the current, and the retired ones.
    pub fn access_jwks(&self) -> AuthResult<JwkSet> {
        export_jwks(&self.access_key_ring)
    }

    /// Public keys for checking ID tokens. Never give them to an API.
    pub fn id_jwks(&self) -> AuthResult<JwkSet> {
        export_jwks(&self.id_key_ring)
    }
}

fn read(ring: &Arc<RwLock<Ed25519KeyRing>>) -> AuthResult<RwLockReadGuard<'_, Ed25519KeyRing>> {
    ring.read()
        .map_err(|_| AuthError::StoreUnavailable("key ring lock poisoned".to_owned()))
}

/// The set carries no `generation` on purpose. A verifier that has seen a number refuses a lower
/// one, and the same one with other keys, until it is restarted, and an hour later it has no keys.
/// A retired key leaves the set by the clock alone, and a restored database would count from an
/// older number: all services would stop accepting tokens together.
fn export_jwks(ring: &Arc<RwLock<Ed25519KeyRing>>) -> AuthResult<JwkSet> {
    let keys = read(ring)?
        .entries()
        .values()
        .map(|entry| match &entry.public_key {
            PublicSigningKey::Ed25519(vk) => PublicJwk::Okp(OkpJwk {
                kty: "OKP".to_owned(),
                crv: "Ed25519".to_owned(),
                alg: SigningAlgorithm::EdDsa.as_jws_alg().to_owned(),
                key_use: "sig".to_owned(),
                key_ops: vec!["verify".to_owned()],
                kid: entry.kid.clone(),
                x: URL_SAFE_NO_PAD.encode(vk.as_bytes()),
            }),
            PublicSigningKey::MlDsa44(pk) => PublicJwk::Akp(AkpJwk {
                kty: "AKP".to_owned(),
                alg: SigningAlgorithm::MlDsa44.as_jws_alg().to_owned(),
                key_use: "sig".to_owned(),
                key_ops: vec!["verify".to_owned()],
                kid: entry.kid.clone(),
                pub_key: URL_SAFE_NO_PAD.encode(pk.as_bytes()),
            }),
            PublicSigningKey::MlDsa65(pk) => PublicJwk::Akp(AkpJwk {
                kty: "AKP".to_owned(),
                alg: SigningAlgorithm::MlDsa65.as_jws_alg().to_owned(),
                key_use: "sig".to_owned(),
                key_ops: vec!["verify".to_owned()],
                kid: entry.kid.clone(),
                pub_key: URL_SAFE_NO_PAD.encode(pk.as_bytes()),
            }),
        })
        .collect();
    Ok(JwkSet { keys })
}

fn sign(signer: &SigningKeyPair, typ: &str, payload: &impl Serialize) -> AuthResult<String> {
    let header = Header {
        alg: signer.algorithm().as_jws_alg(),
        typ,
        kid: signer.kid(),
    };
    let encode = |json: serde_json::Result<Vec<u8>>| {
        json.map(|json| URL_SAFE_NO_PAD.encode(json))
            .map_err(|error| AuthError::Serialization(error.to_string()))
    };
    let mut token = encode(serde_json::to_vec(&header))?;
    token.push('.');
    token.push_str(&encode(serde_json::to_vec(payload))?);
    let signature = signer.sign_bytes(token.as_bytes())?;
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(signature));
    if token.len() > MAX_TOKEN_BYTES {
        return Err(cannot_issue(Reason::TokenSize));
    }
    Ok(token)
}

fn cannot_issue(reason: Reason) -> AuthError {
    AuthError::InvalidConfig(format!("no verifier would accept this token: {reason}"))
}

/// Checks form and signature of a token that only the module reads, and reads its fields.
fn open<T: DeserializeOwned>(
    token: &str,
    typ: &str,
    ring: &Arc<RwLock<Ed25519KeyRing>>,
) -> AuthResult<T> {
    let ring = read(ring)?;
    let signed = verify_signed(token.as_bytes(), typ, |kid| ring.public_key(kid))?;
    serde_json::from_slice(signed.payload()).map_err(|_| AuthError::TokenRefused {
        reason: "payload_fields",
    })
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use oxi_auth_verify_core::KeySet;
    use uuid::Uuid;

    use super::*;
    use crate::keys::KeyDomain;

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 23, 6, 0, 0)
            .single()
            .expect("valid timestamp")
    }

    fn interactive_worst_case_spec(now: DateTime<Utc>) -> AccessTokenSpec {
        let person = Uuid::from_u128(0x0194_1234_5678_7abc_9def_0123_4567_89ab);
        let tenant = Uuid::from_u128(0x0194_1234_5678_7abc_9def_0123_4567_89ad);
        let place = Uuid::from_u128(0x0194_1234_5678_7abc_9def_0123_4567_89ae);
        let sid = Uuid::from_u128(0x0194_1234_5678_7abc_9def_0123_4567_89af);
        AccessTokenSpec {
            sub: person.to_string(),
            client_id: "oxi-web".to_owned(),
            audience: None,
            tenant_id: tenant,
            place_id: place,
            principal_kind: PrincipalKind::Interactive,
            sid: Some(sid.to_string()),
            membership_ver: Some(999_999_999),
            auth_time: Some(now),
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            amr: vec!["pwd".to_owned(), "totp".to_owned(), "passkey".to_owned()],
            cnf: None,
        }
    }

    #[test]
    fn mldsa44_cookie_fits_within_4096_bytes() {
        let now = fixed_now();
        let access_key = SigningKeyPair::generate(
            "access-2026-12",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa44,
        )
        .unwrap();
        let id_key =
            SigningKeyPair::generate("id-2026-12", KeyDomain::IdJwt, SigningAlgorithm::MlDsa44)
                .unwrap();
        let access_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(access_key)));
        let id_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(id_key)));

        validate_access_ring_for_cookie_transport(&access_ring.read().unwrap(), true).unwrap();

        let engine = Ed25519JwtEngine::new(
            Arc::clone(&access_ring),
            id_ring,
            "https://auth.example.test",
            "oxi-api",
        )
        .unwrap();
        let token = engine
            .issue_access_token(
                &interactive_worst_case_spec(now),
                now,
                Duration::minutes(15),
            )
            .unwrap();

        let set_cookie = format_access_token_cookie(DEFAULT_ACCESS_TOKEN_COOKIE_NAME, &token)
            .expect("ML-DSA-44 worst-case interactive access cookie must fit in <= 4096 B");
        assert!(
            set_cookie.len() <= MAX_BROWSER_COOKIE_BYTES,
            "ML-DSA-44 cookie exceeded 4096 B: {} bytes",
            set_cookie.len()
        );
        assert!(set_cookie.ends_with(ACCESS_TOKEN_COOKIE_ATTRIBUTES));

        // Verify the real signed token through oxi-auth-verify-core and exported RFC 9964 JWKS.
        let verified = engine.verify_access_token(&token, now).unwrap();
        assert_eq!(verified.kid, "access-2026-12");
        let jwks = engine.access_jwks().unwrap();
        let key_set = KeySet::from_json(&serde_json::to_vec(&jwks).unwrap()).unwrap();
        assert!(key_set.get("access-2026-12").is_some());
    }

    #[test]
    fn mldsa65_rejected_for_browser_cookie() {
        let now = fixed_now();
        assert!(!SigningAlgorithm::MlDsa65.fits_browser_cookie());
        assert!(matches!(
            validate_browser_cookie_algorithm(SigningAlgorithm::MlDsa65),
            Err(AuthError::InvalidConfig(_))
        ));

        let access_key = SigningKeyPair::generate(
            "access-65-1",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa65,
        )
        .unwrap();
        let id_key =
            SigningKeyPair::generate("id-65-1", KeyDomain::IdJwt, SigningAlgorithm::MlDsa65)
                .unwrap();
        let ring = Ed25519KeyRing::new(access_key);

        // Active ML-DSA-65 fails closed for browser cookie transport, succeeds for Bearer/DPoP.
        assert!(matches!(
            validate_access_ring_for_cookie_transport(&ring, true),
            Err(AuthError::InvalidConfig(_))
        ));
        assert!(validate_access_ring_for_cookie_transport(&ring, false).is_ok());

        // Held/pending ML-DSA-65 (as loaded by KeyFile::open before DB sync) also fails closed.
        let held_key = SigningKeyPair::generate(
            "access-65-2",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa65,
        )
        .unwrap();
        let mut held_ring = Ed25519KeyRing::new(held_key);
        held_ring.hold_unconfirmed_signer();
        assert!(matches!(
            validate_access_ring_for_cookie_transport(&held_ring, true),
            Err(AuthError::InvalidConfig(_))
        ));

        // Real signed ML-DSA-65 token works for Bearer/DPoP (<= 8192 B) but exceeds 4096 B cookie.
        let access_ring = Arc::new(RwLock::new(ring));
        let id_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(id_key)));
        let engine =
            Ed25519JwtEngine::new(access_ring, id_ring, "https://auth.example.test", "oxi-api")
                .unwrap();
        let token = engine
            .issue_access_token(
                &interactive_worst_case_spec(now),
                now,
                Duration::minutes(15),
            )
            .unwrap();
        assert!(token.len() > MAX_BROWSER_COOKIE_BYTES);
        assert!(token.len() <= MAX_TOKEN_BYTES);
        assert!(engine.verify_access_token(&token, now).is_ok());
        assert!(matches!(
            format_access_token_cookie(DEFAULT_ACCESS_TOKEN_COOKIE_NAME, &token),
            Err(AuthError::InvalidConfig(_))
        ));
    }
}
