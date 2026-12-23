//! Ports for delivering one-time codes to phone numbers (voice call with fallback SMS).

use std::future::Future;

use crate::phone::{PhoneChannel, PhoneDelivery, PhoneError, PhoneMessage};

/// Sends a one-time code to a verified phone number, typically attempting a voice or flash call
/// first and falling back to SMS on failure or timeout.
#[dynosaur::dynosaur(pub DynPhoneSender = dyn(box) PhoneSender)]
pub trait PhoneSender: Send + Sync {
    fn send(
        &self,
        message: &PhoneMessage,
    ) -> impl Future<Output = Result<PhoneDelivery, PhoneError>> + Send;
}

/// Single-channel telephony transport used to compose primary (voice call) and fallback (SMS)
/// delivery pipelines without coupling the core to a specific vendor.
pub trait PhoneChannelSender: Send + Sync {
    fn deliver(
        &self,
        channel: PhoneChannel,
        message: &PhoneMessage,
    ) -> impl Future<Output = Result<(), PhoneError>> + Send;
}
