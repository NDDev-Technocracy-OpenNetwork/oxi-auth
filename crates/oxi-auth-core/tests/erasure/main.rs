//! Erasure checks cover hand-written cases, a synthetic two-line journal and random
//! histories with failures at any moment and restores from copies.
//!
//! Random runs start from a new number every time and print it on a failure. To repeat one:
//! `ERASURE_SEED=<number> ERASURE_HISTORIES=1 cargo test -p oxi-auth-core --test erasure`.

mod actions;
mod foreign;
mod random;
mod recovery;
mod request;
mod rules;
mod steps;
mod support;
mod truth;
mod world;
