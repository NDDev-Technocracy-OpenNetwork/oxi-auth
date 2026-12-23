//! Registration of an external identity provider.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};
use ts_rs::TS;
use url::Url;
use utoipa::ToSchema;

use super::telegram::TELEGRAM_ISSUER;
use crate::error::{AuthError, AuthResult};
use crate::factors::{MAX_OAUTH_SCOPE_BYTES, MAX_OAUTH_SCOPES};
use crate::secret::SecretString;

/// Signatures an ID token may carry. Shared-secret signatures are absent on purpose: with them
/// anyone who knows the client secret, or a public key taken for a secret, could sign a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub enum IdTokenAlg {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

/// Supported upstream OAuth 2.1 / OIDC identity providers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProviderKind {
    Google,
    Apple,
    #[serde(rename = "github")]
    GitHub,
    Telegram,
    GenericOidc,
}

impl OAuthProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Apple => "apple",
            Self::GitHub => "github",
            Self::Telegram => "telegram",
            Self::GenericOidc => "oidc",
        }
    }

    /// `None` for a word of a newer version.
    pub fn from_code(code: &str) -> Option<Self> {
        [
            Self::Google,
            Self::Apple,
            Self::GitHub,
            Self::Telegram,
            Self::GenericOidc,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == code)
    }

    /// Decode a provider kind string stored in PostgreSQL (`as_str`) or serialized via serde.
    pub fn from_stored(raw: &str) -> Option<Self> {
        match raw {
            "google" => Some(Self::Google),
            "apple" => Some(Self::Apple),
            "github" => Some(Self::GitHub),
            "telegram" => Some(Self::Telegram),
            "oidc" | "generic_oidc" => Some(Self::GenericOidc),
            _ => None,
        }
    }

    /// The name people know. A provider of the project itself has none here.
    pub fn brand(self) -> Option<&'static str> {
        match self {
            Self::Google => Some("Google"),
            Self::Apple => Some("Apple"),
            Self::GitHub => Some("GitHub"),
            Self::Telegram => Some("Telegram"),
            Self::GenericOidc => None,
        }
    }

    /// Whether the provider proves the identity with a signed ID token.
    pub fn issues_id_token(self) -> bool {
        match self {
            Self::Google | Self::Apple | Self::Telegram | Self::GenericOidc => true,
            Self::GitHub => false,
        }
    }

    /// Scopes without which the provider does not name the person.
    fn required_scopes(self) -> &'static [&'static str] {
        match self {
            // `profile` brings `id`, the number every way into Telegram shares.
            Self::Telegram => &["openid", "profile"],
            Self::Google | Self::Apple | Self::GitHub | Self::GenericOidc => &[],
        }
    }

    /// Whether the provider answers with a form POST from its own site instead of a redirect.
    ///
    /// Apple demands `response_mode=form_post` as soon as any scope is requested, and a sign-in
    /// without scopes is refused here.
    pub fn answers_with_form_post(self) -> bool {
        matches!(self, Self::Apple)
    }
}

/// How this server proves its own identity at the token endpoint of the provider.
///
/// Written as one object: `method` and the fields this method needs.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "ClientAuthFields")]
pub enum OAuthClientAuth {
    /// Public client without a secret.
    None,
    /// `client_id` and `client_secret` in the request body.
    ClientSecretPost { secret: SecretString },
    /// HTTP Basic, both parts form-encoded first (RFC 6749, 2.3.1).
    ClientSecretBasic { secret: SecretString },
    /// Sign in with Apple: a short-lived ES256 JWT, signed anew for every exchange.
    ApplePrivateKey {
        team_id: String,
        key_id: String,
        /// Contents of the `.p8` file issued by Apple.
        private_key_pem: SecretString,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClientAuthMethod {
    None,
    ClientSecretPost,
    ClientSecretBasic,
    ApplePrivateKey,
}

/// The object as written. A plain struct, unlike a tagged enum, lets the reader of a settings file
/// name the exact field that is wrong.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientAuthFields {
    method: ClientAuthMethod,
    secret: Option<SecretString>,
    team_id: Option<String>,
    key_id: Option<String>,
    private_key_pem: Option<SecretString>,
}

impl TryFrom<ClientAuthFields> for OAuthClientAuth {
    type Error = &'static str;

    fn try_from(fields: ClientAuthFields) -> Result<Self, Self::Error> {
        use ClientAuthMethod as Method;

        let ClientAuthFields {
            method,
            secret,
            team_id,
            key_id,
            private_key_pem,
        } = fields;
        match (method, secret, team_id, key_id, private_key_pem) {
            (Method::None, None, None, None, None) => Ok(Self::None),
            (Method::ClientSecretPost, Some(secret), None, None, None) => {
                Ok(Self::ClientSecretPost { secret })
            }
            (Method::ClientSecretBasic, Some(secret), None, None, None) => {
                Ok(Self::ClientSecretBasic { secret })
            }
            (Method::ApplePrivateKey, None, Some(team_id), Some(key_id), Some(key)) => {
                Ok(Self::ApplePrivateKey {
                    team_id,
                    key_id,
                    private_key_pem: key,
                })
            }
            _ => Err("the fields do not match the method"),
        }
    }
}

/// What stops an authorization code stolen from one browser from being used in another
/// (RFC 9700, 2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthCodeProtection {
    /// PKCE with S256. The provider must be known to enforce it.
    S256,
    /// The OIDC `nonce` of a signed ID token. Only for a client with a secret: a stolen code of a
    /// public client can be redeemed directly at the provider (RFC 9700, 4.5.3.2).
    OidcNonce,
}

/// Strictly validated OAuth 2.1 provider registration with exact pre-registered redirects
/// and allowlisted scopes.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthProviderConfig {
    pub provider_id: String,
    pub kind: OAuthProviderKind,
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub jwks_uri: Option<Url>,
    pub userinfo_endpoint: Option<Url>,
    pub client_id: String,
    pub client_auth: OAuthClientAuth,
    pub code_protection: OAuthCodeProtection,
    /// Exact pre-registered pages of the application that receive the answer (matched
    /// byte-for-byte, never wildcard or parsed-host!).
    ///
    /// A provider that answers with a form POST does not see them: it gets the address of this
    /// server, which then sends the browser to the page.
    #[serde(deserialize_with = "absolute_urls")]
    pub allowed_redirect_uris: BTreeSet<String>,
    /// Allowlisted OAuth scopes; any extra requested scope is strictly rejected.
    pub allowed_scopes: BTreeSet<String>,
    /// Allowed JOSE signature algorithms for this IdP's ID tokens.
    pub allowed_id_token_algs: BTreeSet<IdTokenAlg>,
}

/// Read page addresses exactly as written, refusing the ones a browser could not be sent to.
fn absolute_urls<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BTreeSet<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(try_from = "String")]
    struct Page(String);

    impl TryFrom<String> for Page {
        type Error = &'static str;

        fn try_from(written: String) -> Result<Self, Self::Error> {
            validate_redirect_uri(&written)?;
            Ok(Self(written))
        }
    }

    let pages = Vec::<Page>::deserialize(deserializer)?;
    Ok(pages.into_iter().map(|page| page.0).collect())
}

impl std::fmt::Debug for OAuthProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthProviderConfig")
            .field("provider_id", &self.provider_id)
            .field("kind", &self.kind)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("code_protection", &self.code_protection)
            .finish()
    }
}

impl OAuthProviderConfig {
    /// Reject a registration that could not work or would not be safe. The error starts with the name
    /// of the field and never repeats its value.
    pub fn validate(&self) -> AuthResult<()> {
        let refuse = |reason: &str| Err(AuthError::InvalidConfig(reason.to_owned()));

        if self.kind.issues_id_token() {
            if self.jwks_uri.is_none() {
                return refuse("jwks_uri: required to verify ID tokens");
            }
            if self.allowed_id_token_algs.is_empty() {
                return refuse("allowed_id_token_algs: must not be empty");
            }
        }
        if self.code_protection == OAuthCodeProtection::OidcNonce {
            if !self.kind.issues_id_token() {
                return refuse("code_protection: oidc_nonce needs a signed ID token");
            }
            if matches!(self.client_auth, OAuthClientAuth::None) {
                return refuse("code_protection: oidc_nonce needs a client with a secret");
            }
        }
        if self.kind == OAuthProviderKind::Telegram {
            if self.issuer != TELEGRAM_ISSUER {
                return refuse("issuer: Telegram's is https://oauth.telegram.org");
            }
            if self.code_protection != OAuthCodeProtection::S256 {
                return refuse("code_protection: Telegram may leave the nonce out, use s256");
            }
            if self
                .allowed_id_token_algs
                .iter()
                .any(|alg| !matches!(alg, IdTokenAlg::RS256 | IdTokenAlg::ES256))
            {
                return refuse(
                    "allowed_id_token_algs: Telegram names the person only in RS256 and ES256",
                );
            }
        }
        if let Some(scope) = self
            .kind
            .required_scopes()
            .iter()
            .find(|scope| !self.allowed_scopes.contains(**scope))
        {
            return refuse(&format!("allowed_scopes: must contain {scope}"));
        }
        if matches!(self.client_auth, OAuthClientAuth::ApplePrivateKey { .. })
            && self.kind != OAuthProviderKind::Apple
        {
            return refuse("client_auth.method: apple_private_key is only for Apple");
        }
        // The file is checked on reading, a registration made in code is checked here.
        for uri in &self.allowed_redirect_uris {
            if let Err(reason) = validate_redirect_uri(uri) {
                return refuse(&format!("allowed_redirect_uris: {reason}"));
            }
        }
        check_endpoint("authorization_endpoint", &self.authorization_endpoint)?;
        check_endpoint("token_endpoint", &self.token_endpoint)?;
        if let Some(jwks) = &self.jwks_uri {
            check_endpoint("jwks_uri", jwks)?;
        }
        if let Some(userinfo) = &self.userinfo_endpoint {
            check_endpoint("userinfo_endpoint", userinfo)?;
        }
        Ok(())
    }

    /// Validate that `redirect_uri` matches an exact pre-registered entry and all `scopes`
    /// are allowlisted.
    pub fn validate_authorization_request(
        &self,
        redirect_uri: &str,
        requested_scopes: &[String],
    ) -> AuthResult<()> {
        if !self.allowed_redirect_uris.contains(redirect_uri) {
            return Err(AuthError::OAuthError(
                "redirect_uri is not in exact pre-registered allowlist".to_owned(),
            ));
        }
        if requested_scopes.is_empty() {
            return Err(AuthError::OAuthError(
                "at least one allowlisted scope is required".to_owned(),
            ));
        }
        if requested_scopes.len() > MAX_OAUTH_SCOPES {
            return Err(AuthError::OAuthError(format!(
                "too many scopes requested (maximum {MAX_OAUTH_SCOPES})"
            )));
        }
        if requested_scopes
            .iter()
            .any(|scope| scope.len() > MAX_OAUTH_SCOPE_BYTES)
        {
            return Err(AuthError::OAuthError(format!(
                "requested scope exceeds maximum length of {MAX_OAUTH_SCOPE_BYTES} bytes"
            )));
        }
        if let Some(missing) = self
            .kind
            .required_scopes()
            .iter()
            .find(|scope| !requested_scopes.iter().any(|asked| asked == *scope))
        {
            return Err(AuthError::OAuthError(format!(
                "scope '{missing}' is required for provider '{}'",
                self.provider_id
            )));
        }
        for scope in requested_scopes {
            if !self.allowed_scopes.contains(scope) {
                return Err(AuthError::OAuthError(format!(
                    "scope '{scope}' is not allowlisted for provider '{}'",
                    self.provider_id
                )));
            }
        }
        Ok(())
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validates an OAuth redirect URI per RFC 6749 §3.1.2 and RFC 8252:
/// allows `https` with a host, loopback `http`, or reverse-DNS custom native app schemes
/// containing a dot (such as `com.example.app:/cb`); rejects dangerous browser schemes,
/// fragments, embedded credentials, and control/Bidi characters.
fn validate_redirect_uri(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_bidi_control(c))
    {
        return Err("must not contain whitespace, control, or bidi characters");
    }
    let parsed = Url::parse(raw).map_err(|_| "not an absolute URL")?;
    if parsed.fragment().is_some() {
        return Err("must not contain a fragment");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain embedded credentials");
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                return Err("https redirect URI must have a host");
            }
            Ok(())
        }
        "http" => {
            if is_loopback_host(&parsed) {
                Ok(())
            } else {
                Err("must use https (http is permitted only for loopback)")
            }
        }
        scheme => {
            // RFC 8252 §7.1: private-use URI schemes for native apps must use reverse-DNS form
            // containing a dot (never browser schemes such as javascript:, data:, vbscript:, file:).
            let valid_reverse_dns = scheme.contains('.')
                && !scheme.starts_with('.')
                && !scheme.ends_with('.')
                && !scheme.contains("..")
                && scheme.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-')
                });
            if valid_reverse_dns {
                Ok(())
            } else {
                Err("scheme must be https, loopback http, or a reverse-DNS native app scheme")
            }
        }
    }
}

fn check_endpoint(field: &str, url: &Url) -> AuthResult<()> {
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && is_loopback_host(url));
    if !scheme_ok {
        return Err(AuthError::InvalidConfig(format!(
            "{field}: must use https (http is permitted only for loopback)"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::InvalidConfig(format!(
            "{field}: must not contain embedded credentials"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn google() -> OAuthProviderConfig {
        serde_json::from_value(serde_json::json!({
            "provider_id": "google",
            "kind": "google",
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "userinfo_endpoint": null,
            "client_id": "client-1",
            "client_auth": { "method": "client_secret_post", "secret": "very-secret-value" },
            "code_protection": "s256",
            "allowed_redirect_uris": ["https://app.example/cb"],
            "allowed_scopes": ["openid"],
            "allowed_id_token_algs": ["RS256"]
        }))
        .unwrap()
    }

    #[test]
    fn a_complete_registration_is_accepted_and_hides_its_secret() {
        let cfg = google();
        cfg.validate().unwrap();
        assert!(!format!("{cfg:?} {:?}", cfg.client_auth).contains("very-secret-value"));
    }

    #[test]
    fn nonce_protection_needs_an_id_token_and_a_secret() {
        let mut cfg = google();
        cfg.code_protection = OAuthCodeProtection::OidcNonce;
        cfg.validate().unwrap();

        cfg.client_auth = OAuthClientAuth::None;
        assert!(matches!(cfg.validate(), Err(AuthError::InvalidConfig(_))));

        let mut github = google();
        github.kind = OAuthProviderKind::GitHub;
        github.validate().unwrap();
        github.code_protection = OAuthCodeProtection::OidcNonce;
        assert!(matches!(
            github.validate(),
            Err(AuthError::InvalidConfig(_))
        ));
    }

    #[test]
    fn telegram_must_be_able_to_name_the_person() {
        let mut telegram = google();
        telegram.kind = OAuthProviderKind::Telegram;
        telegram.issuer = TELEGRAM_ISSUER.to_owned();
        telegram.allowed_scopes = ["openid", "profile"].map(str::to_owned).into();
        telegram.validate().unwrap();
        let ask = |scopes: &[&str]| {
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            telegram.validate_authorization_request("https://app.example/cb", &scopes)
        };
        ask(&["openid", "profile"]).unwrap();
        assert!(matches!(ask(&["openid"]), Err(AuthError::OAuthError(_))));

        for spoil in [
            (|cfg| cfg.issuer = "https://oauth.telegram.org/".to_owned())
                as fn(&mut OAuthProviderConfig),
            |cfg| cfg.code_protection = OAuthCodeProtection::OidcNonce,
            |cfg| cfg.allowed_id_token_algs = [IdTokenAlg::EdDSA].into(),
            |cfg| cfg.allowed_scopes = ["openid".to_owned()].into(),
        ] {
            let mut cfg = telegram.clone();
            spoil(&mut cfg);
            assert!(matches!(cfg.validate(), Err(AuthError::InvalidConfig(_))));
        }
    }

    #[test]
    fn provider_kinds_are_read_the_way_they_are_stored() {
        for kind in [
            OAuthProviderKind::Google,
            OAuthProviderKind::Apple,
            OAuthProviderKind::GitHub,
            OAuthProviderKind::Telegram,
        ] {
            assert_eq!(serde_json::json!(kind), kind.as_str());
        }
        for kind in [
            OAuthProviderKind::Google,
            OAuthProviderKind::Apple,
            OAuthProviderKind::GitHub,
            OAuthProviderKind::Telegram,
            OAuthProviderKind::GenericOidc,
        ] {
            assert_eq!(OAuthProviderKind::from_stored(kind.as_str()), Some(kind));
        }
        assert_eq!(
            OAuthProviderKind::from_stored("oidc"),
            Some(OAuthProviderKind::GenericOidc)
        );
        assert_eq!(
            OAuthProviderKind::from_stored("generic_oidc"),
            Some(OAuthProviderKind::GenericOidc)
        );
        assert_eq!(
            serde_json::json!(OAuthProviderKind::GenericOidc),
            "generic_oidc"
        );
        assert_eq!(OAuthProviderKind::from_stored("unknown"), None);
    }

    #[test]
    fn shared_secret_and_missing_signatures_are_refused() {
        for alg in ["HS256", "HS384", "HS512", "none", "ES256K"] {
            let read = serde_json::from_value::<IdTokenAlg>(serde_json::json!(alg));
            assert!(read.is_err(), "{alg} must be refused");
        }
        let mut cfg = google();
        cfg.allowed_id_token_algs.clear();
        assert!(cfg.validate().is_err());
        let mut cfg = google();
        cfg.jwks_uri = None;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn client_auth_takes_exactly_the_fields_of_its_method() {
        let read = |value: serde_json::Value| serde_json::from_value::<OAuthClientAuth>(value);
        read(serde_json::json!({"method": "none"})).unwrap();
        read(serde_json::json!({"method": "client_secret_basic", "secret": "s"})).unwrap();
        read(serde_json::json!({
            "method": "apple_private_key", "team_id": "t", "key_id": "k", "private_key_pem": "p"
        }))
        .unwrap();
        for wrong in [
            serde_json::json!({"method": "none", "secret": "s"}),
            serde_json::json!({"method": "client_secret_post"}),
            serde_json::json!({"method": "apple_private_key", "team_id": "t", "key_id": "k"}),
            serde_json::json!({"method": "client_secret_post", "secret": "s", "team_id": "t"}),
            serde_json::json!({"secret": "s"}),
        ] {
            assert!(read(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_registration_in_the_old_format_does_not_load() {
        let mut old = serde_json::json!({
            "provider_id": "google",
            "kind": "google",
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "jwks_uri": null,
            "userinfo_endpoint": null,
            "client_id": "client-1",
            "client_auth": { "method": "none" },
            "code_protection": "s256",
            "allowed_redirect_uris": [],
            "allowed_scopes": [],
            "allowed_id_token_algs": []
        });
        serde_json::from_value::<OAuthProviderConfig>(old.clone()).unwrap();
        old["client_secret"] = serde_json::json!("very-secret-value");
        assert!(serde_json::from_value::<OAuthProviderConfig>(old).is_err());
    }

    #[test]
    fn authorization_request_rejects_excessive_and_oversized_scopes() {
        let cfg = google();
        let too_many = vec!["openid".to_owned(); MAX_OAUTH_SCOPES + 1];
        assert!(matches!(
            cfg.validate_authorization_request("https://app.example/cb", &too_many),
            Err(AuthError::OAuthError(_))
        ));
        let oversized = vec!["x".repeat(MAX_OAUTH_SCOPE_BYTES + 1)];
        assert!(matches!(
            cfg.validate_authorization_request("https://app.example/cb", &oversized),
            Err(AuthError::OAuthError(_))
        ));
    }
}
