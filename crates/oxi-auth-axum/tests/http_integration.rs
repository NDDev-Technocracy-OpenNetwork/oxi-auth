//! HTTP tests on real PostgreSQL 19 and Valkey 9, one file per room in `rooms/`.
//!
//! Run a single room with `cargo test -p oxi-auth-axum --test http_integration rooms::services`.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

mod fakes;
mod rooms;
mod support;
