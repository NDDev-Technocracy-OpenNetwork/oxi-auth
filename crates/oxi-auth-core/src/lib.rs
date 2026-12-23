//! Pure-Rust 2024 zero-I/O hexagonal authentication domain core.
//!
//! Zero `sqlx`, `redis`, `reqwest`, `axum`, `tokio`, or `tracing_subscriber` dependencies.
//! All external I/O, persistence, caching, HTTP, and cryptographic offloading occur through
//! the typed RPITIT / `dynosaur` hexagonal ports in [`ports`].

#[cfg(test)]
#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

pub mod access_key;
pub mod address_code;
pub mod audit;
pub mod claims;
pub mod client;
pub mod clock;
pub mod code;
pub mod consent;
pub mod contact;
pub mod delegation;
pub mod device;
pub mod dpop;
pub mod dto;
pub mod erasure;
pub mod error;
pub mod external;
pub mod factors;
pub mod guessing;
pub mod import;
pub mod imported_password;
pub mod invitation;
pub mod jwt;
pub mod keys;
pub mod letters;
pub mod mail;
pub mod merge;
pub mod oauth;
pub mod older_session;
pub mod one_time;
pub mod password;
pub mod people;
pub mod phone;
pub mod ports;
pub mod preflight;
pub mod principal;
pub mod privacy;
pub mod rate_limit;
pub mod recovery;
pub mod refresh;
pub mod rights;
pub mod screen_pin;
pub mod secret;
pub mod session;
pub mod sign_in;
pub mod text;
pub mod totp;
pub mod weak_password;

pub use clock::{Clock, Entropy, OsEntropy, SystemClock};
pub use error::{AuthError, AuthResult};
pub use preflight::{
    CookieAttributes, CookieBudgetEvaluation, CookieBudgetPolicy, MAX_BROWSER_COOKIE_BYTES,
    PreflightCheck, PreflightReport, PreflightStatus,
};
pub use principal::{
    InteractiveUser, OperatorPrincipal, Principal, PrincipalKind, ServicePrincipal,
};
pub use secret::{
    MAX_DEPLOYMENT_REALM_BYTES, SealedEnvelope, SealingKey, SealingKeyRing, SealingKeyScope,
    SecretBytes, SecretString, validate_deployment_realm,
};
