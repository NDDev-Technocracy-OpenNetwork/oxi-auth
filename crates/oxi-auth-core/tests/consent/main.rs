//! Checks of consents: scenarios, and random histories against an oracle that knows only the list of
//! what has happened.
//!
//! To repeat a failed history:
//! `CONSENT_SEED=<number> CONSENT_HISTORIES=1 cargo test -p oxi-auth-core --test consent`.

#[path = "../../../../tests/i18n/mod.rs"]
mod test_text;

mod commands;
mod erasure;
mod history;
#[path = "../support/numbered.rs"]
mod numbered;
mod oracle;
mod parts;
mod scenarios;
mod store;
