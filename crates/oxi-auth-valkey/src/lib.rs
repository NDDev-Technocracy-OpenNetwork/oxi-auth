//! Valkey for `oxi-auth`: it makes counting attempts cheaper and holds nothing else.
//!
//! Needs Valkey 9.2 or newer. Everything works without it, on PostgreSQL alone.

mod attempts;
mod fallback;

pub use attempts::ValkeyAttemptStore;
pub use fallback::{AcceleratedAttempts, STAY_ON_FALLBACK};
