//! Joining and separating records in the tables.
//!
//! - `histories` plays the random histories of `oxi-auth-core` through the real tables and compares
//!   every answer and every row with the same oracle.
//! - `races` lets two connections meet.
//! - `breaks` breaks the connection at every point.
//! - `tables` shows what is closed, what is told, and who sees it; `plans` how much is read.
//! - `who` shows who may do it, `journal` what an organization reads about it afterwards.
//! - `demands` holds the list of everything a membership consists of: a new column needs a decision.

#[path = "../../../oxi-auth-core/tests/merge/deal.rs"]
pub mod deal;
#[path = "../../../oxi-auth-core/tests/merge/life.rs"]
pub mod life;
#[path = "../../../oxi-auth-core/tests/merge/oracle.rs"]
pub mod oracle;
#[path = "../../../oxi-auth-core/tests/merge/world.rs"]
pub mod world;

mod breaks;
mod demands;
mod histories;
mod journal;
mod plans;
mod races;
mod scene;
mod site;
mod tables;
mod who;
