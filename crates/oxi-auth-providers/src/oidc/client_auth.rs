//! How this server identifies itself at the token endpoint of a provider.

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject;
use serde::Serialize;
use url::form_urlencoded::byte_serialize;

/// Apple accepts up to six months; a secret made for one exchange needs minutes.
const APPLE_SECRET_LIFETIME: Duration = Duration::minutes(5);
const APPLE_AUDIENCE: &str = "https://appleid.apple.com";

/// Form-encode one half of the Basic credentials (RFC 6749, 2.3.1 and appendix B).
pub(super) fn encode_for_basic(part: &str) -> String {
    byte_serialize(part.as_bytes()).collect()
}

/// Client secret of Sign in with Apple: an ES256 JWT signed with the developer's `.p8` key.
pub(super) fn apple_client_secret(
    team_id: &str,
    key_id: &str,
    private_key_pem: &SecretString,
    client_id: &str,
    now: DateTime<Utc>,
) -> AuthResult<SecretString> {
    #[derive(Serialize)]
    struct Claims<'a> {
        iss: &'a str,
        iat: i64,
        exp: i64,
        aud: &'a str,
        sub: &'a str,
    }

    let der = PrivatePkcs8KeyDer::from_pem_slice(private_key_pem.expose_secret().as_bytes())
        .map_err(|_| {
            AuthError::InvalidConfig("client_auth.private_key_pem: not a PKCS#8 PEM".to_owned())
        })?;
    let mut header = Header::new(Algorithm::ES256);
    header.typ = None;
    header.kid = Some(key_id.to_owned());
    encode(
        &header,
        &Claims {
            iss: team_id,
            iat: now.timestamp(),
            exp: now
                .checked_add_signed(APPLE_SECRET_LIFETIME)
                .unwrap_or(DateTime::<Utc>::MAX_UTC)
                .timestamp(),
            aud: APPLE_AUDIENCE,
            sub: client_id,
        },
        &EncodingKey::from_ec_der(der.secret_pkcs8_der()),
    )
    .map(SecretString::new)
    .map_err(|_| {
        AuthError::InvalidConfig("client_auth.private_key_pem: not a P-256 key".to_owned())
    })
}
