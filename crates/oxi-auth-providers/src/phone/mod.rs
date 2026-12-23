//! Vendor-neutral phone code delivery: voice call first with automatic SMS fallback.

mod fallback;
mod stub;

pub use fallback::{FallbackPhoneConfig, FallbackPhoneSender, PhoneDeliveryStats};
pub use stub::{ChannelOutcome, RecordedPhoneAttempt, ScriptedPhoneChannel};
