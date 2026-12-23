//! Work handed to agents, in the tables.
//!
//! - `histories` plays the random histories of `oxi-auth-core` through the real commands and
//!   compares every answer and every row with the same oracle.
//! - `courier` takes events to the project.
//! - `races` lets two connections meet, each of them first in turn.
//! - `tables` shows what the database refuses by itself.

#[path = "../../../oxi-auth-core/tests/delegation/commands.rs"]
pub mod commands;
#[path = "../../../oxi-auth-core/tests/support/numbered.rs"]
pub mod numbered;
#[path = "../../../oxi-auth-core/tests/delegation/oracle.rs"]
pub mod oracle;
#[path = "../../../oxi-auth-core/tests/delegation/store.rs"]
pub mod store;
#[path = "../../../oxi-auth-core/tests/delegation/writer.rs"]
pub mod writer;

mod courier;
mod histories;
mod races;
mod site;
mod tables;
