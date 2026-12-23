//! Checks of keys: the text, the door, changing without a pause, and what each caller may do.
//!
//! To repeat a failed history:
//! `KEY_SEED=<number> KEY_HISTORIES=1 cargo test -p oxi-auth-core --test access_key`.

#[path = "../../../../tests/i18n/mod.rs"]
mod test_text;

mod callers;
mod changes;
mod check;
#[path = "../support/numbered.rs"]
mod numbered;
mod text;
mod world;
