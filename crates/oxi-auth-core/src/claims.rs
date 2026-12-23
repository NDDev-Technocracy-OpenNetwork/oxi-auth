//! What the module writes into its tokens, and the fields of the two kinds only it reads back.
//!
//! Access tokens follow the access token contract of oxi-auth-verify. They say who is calling and carry
//! no roles or permissions: those come from the database on every request.

use chrono::{DateTime, Duration, Utc};
use oxi_auth_verify_core::PrincipalKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dpop::ConfirmationClaim;
use crate::error::{AuthError, AuthResult};
use crate::secret::ct_eq_str;

/// Longest lifetime of an access or ID token (1 hour).
pub const MAX_ACCESS_TOKEN_LIFETIME_SECS: i64 = 3600;
/// Longest lifetime of a token that only allows enrolling a second factor (10 minutes).
pub const MAX_MFA_ENROLLMENT_TOKEN_LIFETIME_SECS: i64 = 600;
/// How far the clocks of two servers may differ.
const CLOCK_SKEW_SECS: i64 = 30;
/// Subject prefix of services.
pub const SERVICE_SUBJECT_PREFIX: &str = "service:";

/// Who gets an access token. Issuer and times are added when it is issued.
#[derive(Debug, Clone)]
pub struct AccessTokenSpec {
    /// The person id or `service:<client_id>`.
    pub sub: String,
    pub client_id: String,
    /// The API that accepts the token. `None` is the module's own API.
    pub audience: Option<String>,
    pub tenant_id: Uuid,
    /// The place inside the organization. The root place has the id of the organization.
    pub place_id: Uuid,
    pub principal_kind: PrincipalKind,
    /// Required for everybody but a service, which must not have one.
    pub sid: Option<String>,
    pub membership_ver: Option<u64>,
    pub auth_time: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
    pub amr: Vec<String>,
    /// Optional RFC 9449 DPoP confirmation claim (`cnf.jkt`). `None` omits `cnf` completely.
    pub cnf: Option<ConfirmationClaim>,
}

/// Payload of an access token. The field names are those of the contract.
#[derive(Serialize)]
pub(crate) struct AccessTokenPayload<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    client_id: &'a str,
    jti: Uuid,
    token_use: &'static str,
    principal_kind: PrincipalKind,
    tenant_id: Uuid,
    place_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    membership_ver: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    iat: i64,
    nbf: i64,
    exp: i64,
    scopes: &'a [String],
    amr: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    cnf: Option<&'a ConfirmationClaim>,
}

impl<'a> AccessTokenPayload<'a> {
    pub(crate) fn new(
        spec: &'a AccessTokenSpec,
        issuer: &'a str,
        audience: &'a str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> AuthResult<Self> {
        let iat = now.timestamp();
        if let Some(ref cnf) = spec.cnf {
            cnf.validate()?;
        }
        Ok(Self {
            iss: issuer,
            aud: audience,
            sub: &spec.sub,
            client_id: &spec.client_id,
            jti: Uuid::now_v7(),
            token_use: "access",
            principal_kind: spec.principal_kind,
            tenant_id: spec.tenant_id,
            place_id: spec.place_id,
            sid: spec.sid.as_deref(),
            membership_ver: spec.membership_ver,
            auth_time: spec.auth_time.map(|time| time.timestamp()),
            iat,
            nbf: iat,
            exp: expiry(iat, ttl, MAX_ACCESS_TOKEN_LIFETIME_SECS)?,
            scopes: &spec.scopes,
            amr: &spec.amr,
            cnf: spec.cnf.as_ref(),
        })
    }
}

/// Who gets an ID token. Issuer and times are added when it is issued.
#[derive(Debug, Clone)]
pub struct IdTokenSpec {
    pub person_id: Uuid,
    pub tenant_id: Uuid,
    /// The application that the person signed in to. It is the audience of the token.
    pub client_id: String,
    pub nonce: Option<String>,
    pub auth_time: DateTime<Utc>,
    pub amr: Vec<String>,
}

/// Fields of an ID token (`typ` is `JWT`). It tells one application that a person signed in and
/// never opens an API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    pub jti: Uuid,
    pub token_use: String,
    pub tenant_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub auth_time: i64,
    pub iat: i64,
    pub exp: i64,
    pub amr: Vec<String>,
}

impl IdTokenClaims {
    const TOKEN_USE: &str = "id";

    pub(crate) fn new(
        spec: IdTokenSpec,
        issuer: &str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> AuthResult<Self> {
        let iat = now.timestamp();
        Ok(Self {
            iss: issuer.to_owned(),
            aud: spec.client_id,
            sub: spec.person_id,
            jti: Uuid::now_v7(),
            token_use: Self::TOKEN_USE.to_owned(),
            tenant_id: spec.tenant_id,
            nonce: spec.nonce,
            auth_time: spec.auth_time.timestamp(),
            iat,
            exp: expiry(iat, ttl, MAX_ACCESS_TOKEN_LIFETIME_SECS)?,
            amr: spec.amr,
        })
    }

    pub(crate) fn check(
        &self,
        issuer: &str,
        client_id: &str,
        nonce: Option<&str>,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        require(self.iss == issuer, "iss_mismatch")?;
        require(self.aud == client_id, "aud_mismatch")?;
        require(self.token_use == Self::TOKEN_USE, "token_use_mismatch")?;
        require(
            nonce.is_none_or(|expected| {
                self.nonce
                    .as_deref()
                    .is_some_and(|actual| ct_eq_str(actual, expected))
            }),
            "nonce_mismatch",
        )?;
        let lifetime = MAX_ACCESS_TOKEN_LIFETIME_SECS;
        check_times(self.iat, self.exp, self.auth_time, lifetime, now)
    }
}

/// Who gets a token for enrolling a second factor. Issuer and times are added when it is issued.
#[derive(Debug, Clone)]
pub struct MfaEnrollmentSpec {
    pub person_id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    pub enrollment_sid: String,
    pub primary_amr: Vec<String>,
    pub auth_time: DateTime<Utc>,
}

/// Fields of a token for enrolling a second factor (`typ` is `mfa-enroll+jwt`).
///
/// A person who must have a second factor and has none gets it instead of a session. It opens only
/// the routes that enroll one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaEnrollmentClaims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    pub client_id: String,
    pub jti: Uuid,
    pub token_use: String,
    pub tenant_id: Uuid,
    pub enrollment_sid: String,
    pub primary_amr: Vec<String>,
    pub auth_time: i64,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

impl MfaEnrollmentClaims {
    const TOKEN_USE: &str = "mfa_enrollment";

    pub(crate) fn new(
        spec: MfaEnrollmentSpec,
        issuer: &str,
        audience: &str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> AuthResult<Self> {
        let iat = now.timestamp();
        Ok(Self {
            iss: issuer.to_owned(),
            aud: audience.to_owned(),
            sub: spec.person_id,
            client_id: spec.client_id,
            jti: Uuid::now_v7(),
            token_use: Self::TOKEN_USE.to_owned(),
            tenant_id: spec.tenant_id,
            enrollment_sid: spec.enrollment_sid,
            primary_amr: spec.primary_amr,
            auth_time: spec.auth_time.timestamp(),
            iat,
            nbf: iat,
            exp: expiry(iat, ttl, MAX_MFA_ENROLLMENT_TOKEN_LIFETIME_SECS)?,
        })
    }

    pub(crate) fn check(&self, issuer: &str, audience: &str, now: DateTime<Utc>) -> AuthResult<()> {
        require(self.iss == issuer, "iss_mismatch")?;
        require(self.aud == audience, "aud_mismatch")?;
        require(self.token_use == Self::TOKEN_USE, "token_use_mismatch")?;
        require(self.nbf == self.iat, "time_order")?;
        let lifetime = MAX_MFA_ENROLLMENT_TOKEN_LIFETIME_SECS;
        check_times(self.iat, self.exp, self.auth_time, lifetime, now)
    }
}

fn expiry(iat: i64, ttl: Duration, longest: i64) -> AuthResult<i64> {
    let ttl = ttl.num_seconds();
    if !(1..=longest).contains(&ttl) {
        return Err(AuthError::InvalidConfig(format!(
            "the token lifetime must be from 1 to {longest} seconds"
        )));
    }
    Ok(iat.saturating_add(ttl))
}

/// The time rules of the access token contract, for the kinds of tokens that only we read.
fn check_times(
    iat: i64,
    exp: i64,
    auth_time: i64,
    longest: i64,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let latest = now.timestamp().saturating_add(CLOCK_SKEW_SECS);
    let earliest = now.timestamp().saturating_sub(CLOCK_SKEW_SECS);
    require(iat < exp, "time_order")?;
    require(exp.saturating_sub(iat) <= longest, "lifetime")?;
    require(iat <= latest, "iat_in_future")?;
    require(exp > earliest, "expired")?;
    require(auth_time <= latest, "auth_time_in_future")
}

fn require(condition: bool, reason: &'static str) -> AuthResult<()> {
    condition
        .then_some(())
        .ok_or(AuthError::TokenRefused { reason })
}
