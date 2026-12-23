//! Checks of joining two records and undoing it: cases by hand and random histories against
//! an oracle that reads the journal of writes.
//!
//! Random runs start from a new number every time and print it on a failure. To repeat one:
//! `MERGE_SEED=<number> MERGE_CASES=1 cargo test -p oxi-auth-core --test merge`.

mod deal;
mod demands;
mod history;
// Public: a storage uses a part of it.
pub mod life;
mod limits;
mod merging;
mod operator;
mod oracle;
mod plans;
mod stored;
mod undoing;
mod weak;
mod who;
mod world;
