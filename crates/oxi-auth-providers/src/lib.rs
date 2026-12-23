//! Pooled async external identity, WebAuthn Level 3 Passkey, OAuth 2.1/OIDC, templated mail over SMTP or
//! Resend, a local file of breached passwords, and concurrency-bounded Tokio Argon2id adapters.
//!
//! Strictly async `reqwest 0.13.5` with explicit `rustls` + `aws-lc-rs` (ZERO `reqwest::blocking`).

pub mod breached;
pub mod config_file;
pub mod http_client;
pub mod key_file;
pub mod mail;
pub mod oidc;
pub mod passkey;
pub mod password_pool;
pub mod phone;
mod standard;

pub use breached::BreachedPasswordFile;
pub use http_client::{
    HttpTlsOptions, build_pooled_rustls_client, build_pooled_rustls_client_with_tls,
};
pub use key_file::{KeyFile, PublicKeyEntry, watch_signing_keys};
pub use mail::ProjectMailSender;
pub use oidc::PooledOAuthIdpClient;
pub use passkey::{PasskeyConfig, WebAuthnPasskeyProvider};
pub use password_pool::TokioPasswordHasher;
pub use phone::{FallbackPhoneConfig, FallbackPhoneSender, PhoneDeliveryStats};
pub use standard::StandardProviders;
