//! Checks of delegations and receipts: scenarios of the plan and random histories against an oracle
//! that knows only the list of what has happened.
//!
//! To repeat a failed history:
//! `DELEGATION_SEED=<number> DELEGATION_HISTORIES=1 cargo test -p oxi-auth-core --test delegation`.

#[path = "../../../../tests/i18n/mod.rs"]
mod test_text;

mod commands;
mod history;
#[path = "../support/numbered.rs"]
mod numbered;
mod oracle;
mod parts;
mod scenarios;
mod store;
mod writer;
