#![doc = include_str!("../README.md")]

mod acknowledge;
mod bucket;
mod cleaner;
mod http;
mod journal;
mod sealed;
mod settings;
mod start;

pub use acknowledge::{AcknowledgeError, AcknowledgedDamage, DamageDisposition};
pub use bucket::StorageError;
pub use cleaner::{CleanError, Cleaned, Cleaner, Stop};
pub use journal::S3Journal;
pub use settings::{Lock, Settings, SigningKeys, Sites};
pub use start::{StartError, Weakness};

#[cfg(test)]
#[path = "../tests/journal/mod.rs"]
mod journal_tests;
