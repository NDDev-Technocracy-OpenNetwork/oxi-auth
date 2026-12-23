//! Checks of the calculation of rights: hand-written cases and random worlds against a naive oracle.
//!
//! Random runs start from a new number every time and print it on a failure. To repeat one:
//! `RIGHTS_SEED=<number> RIGHTS_QUESTIONS=1 cargo test -p oxi-auth-core --test rights`.

#[path = "../../../../tests/i18n/mod.rs"]
mod test_text;

mod adapter;
mod agent;
mod answers;
mod catalog;
mod depth;
mod generate;
mod handout;
#[path = "../support/numbered.rs"]
mod numbered;
mod oracle;
mod oracle_changes;
mod owner;
mod places;
mod random;
mod released;
mod review_cases;
mod shrink;
mod speed;
mod subject;
mod world;
