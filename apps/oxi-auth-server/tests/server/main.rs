//! Tests of the real server binary on real PostgreSQL 19 and Valkey 9, in one test binary.

#[path = "../../../../tests/i18n/mod.rs"]
mod test_text;

mod account;
mod contacts;
mod erasure;
mod import;
#[path = "../../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;
mod journal;
mod operator_door;
mod operator_key;
mod owner;
mod sealing_keys;
mod signing_keys;
mod support;
