use chrono::{DateTime, Utc};
use rand::RngCore;
use rand::rngs::OsRng;

/// Pure time source port injected into domain state transitions.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// Default production UTC system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Pure cryptographic entropy source port injected into key/token generators.
pub trait Entropy: Send + Sync {
    fn fill_bytes(&self, dest: &mut [u8]);
}

/// Default OS CSPRNG entropy source.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        OsRng.fill_bytes(dest);
    }
}
