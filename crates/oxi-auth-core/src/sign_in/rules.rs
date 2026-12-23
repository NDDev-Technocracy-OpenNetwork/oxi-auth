//! What a project chooses about signing in.

use chrono::Duration;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use super::place::TrustedPlaceRule;
use super::proof::Proof;
use crate::contact::ContactKind;
use crate::device::DEVICE_MARK_DAYS;
use crate::error::{AuthError, AuthResult};

/// How long a device is trusted when the project says nothing. The only place this number is in.
pub const DEFAULT_REMEMBER_DAYS: i64 = 30;

/// Something a sign-in starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum FirstStep {
    EmailCode,
    /// One-time code delivered by voice call with fallback SMS. Off by default; never a second step.
    PhoneCode,
    Password,
    Passkey,
    /// Accounts at external providers.
    External,
    /// The project has names of its own for people, such as the number of a member card. The person
    /// still proves a password or a code after it.
    Own,
}

/// Something that confirms an important action of the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmingStep {
    /// The PIN of the screen.
    ScreenPin,
    Password,
    EmailCode,
    /// A code from an application, or a recovery code.
    Totp,
    Passkey,
}

/// Rules for one kind of people. A project with readers and staff has two sets of routes, and each
/// has rules of its own. The defaults are safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignInRules {
    /// Every way to start, in the order the screen shows them. A way that is not here does not work
    /// on any route, whoever has it.
    pub ways: Vec<FirstStep>,
    /// Kinds of addresses that name a person at sign-in and at recovery.
    pub addresses: Vec<ContactKind>,
    /// A code by email is a second step for somebody who has no stronger one, also when it is no
    /// way to start.
    pub email_code_counts: bool,
    /// It is one after an external account too. The mailbox is often part of that account.
    pub email_code_counts_after_external: bool,
    /// Somebody who has a passkey always needs it, also when nobody requires a second step.
    pub passkey_is_required_once_added: bool,
    /// Require a second step for every sign-in on this router, even when a membership row itself
    /// has `requires_second_factor = false`. Defaults to `false` in [`SignInRules::general`] and
    /// `true` in [`SignInRules::staff_admin`].
    pub second_step_required: bool,
    /// Days a device goes without a second step after the person has asked for it. `None`: a second
    /// step with every sign-in.
    pub remember_days: Option<i64>,
    /// The screen comes with "this is my own device" ticked already.
    pub remember_by_default: bool,
    /// Seconds a proof is fresh enough for an important action.
    pub confirmation_secs: i64,
    /// Any one of these confirms an important action of the project. `None`, and somebody who has
    /// none of them: the strongest thing the person has. Changes of the ways to sign in never go by
    /// this list, see [`ImportantAction`](super::ImportantAction).
    pub confirm_with: Option<Vec<ConfirmingStep>>,
    /// The PIN of the screen is enough to change an address. Whoever knows it then gets the letters
    /// of the person and with them the account, so this is off unless the project wants it. A
    /// password, a second step, and the PIN itself stay out of its reach.
    pub address_change_by_pin: bool,
    pub trusted_place: TrustedPlaceRule,
}

impl Default for SignInRules {
    fn default() -> Self {
        Self::general()
    }
}

fn has_repeats<T: PartialEq>(list: &[T]) -> bool {
    (list.iter().enumerate()).any(|(at, item)| list[..at].contains(item))
}

impl SignInRules {
    /// Preset for general-purpose projects (same as [`Default::default`]): email code and password
    /// as primary sign-in methods, optional Passkey (`passkey_is_required_once_added = false`) and
    /// external providers, 30-day device memory, and per-membership second-step enforcement.
    #[must_use]
    pub fn general() -> Self {
        Self {
            ways: vec![
                FirstStep::EmailCode,
                FirstStep::Password,
                FirstStep::Passkey,
                FirstStep::External,
            ],
            addresses: vec![ContactKind::Email, ContactKind::Phone],
            email_code_counts: true,
            email_code_counts_after_external: false,
            passkey_is_required_once_added: false,
            second_step_required: false,
            remember_days: Some(DEFAULT_REMEMBER_DAYS),
            remember_by_default: false,
            confirmation_secs: 300,
            confirm_with: None,
            address_change_by_pin: false,
            trusted_place: TrustedPlaceRule::Either,
        }
    }

    /// Preset for staff and administrative panels: mandatory two-step sign-in with password plus
    /// email code on every sign-in (`second_step_required = true`, `remember_days = None`),
    /// refusing bare password-only and bare email-code-only sign-in. Passkey and TOTP remain
    /// permitted as optional stronger factors.
    #[must_use]
    pub fn staff_admin() -> Self {
        Self {
            ways: vec![FirstStep::Password, FirstStep::Passkey],
            addresses: vec![ContactKind::Email],
            email_code_counts: true,
            email_code_counts_after_external: false,
            passkey_is_required_once_added: false,
            second_step_required: true,
            remember_days: None,
            remember_by_default: false,
            confirmation_secs: 300,
            confirm_with: None,
            address_change_by_pin: false,
            trusted_place: TrustedPlaceRule::Either,
        }
    }

    /// Refuse to start with rules that cannot work.
    pub fn validate(&self) -> AuthResult<()> {
        let refuse = |why: &str| Err(AuthError::InvalidConfig(format!("sign-in rules: {why}")));
        if self.ways.is_empty() || has_repeats(&self.ways) {
            return refuse("ways: name every way once, and at least one");
        }
        if self.ways == [FirstStep::Own] {
            return refuse("ways: a name of the project proves nothing, add a password or a code");
        }
        if has_repeats(&self.addresses) {
            return refuse("addresses: name every kind once");
        }
        let letters = self.is_open(FirstStep::EmailCode) || self.email_code_counts;
        if letters && !self.admits_address(ContactKind::Email) {
            return refuse("a code by email needs `email` in addresses");
        }
        if self.is_open(FirstStep::PhoneCode) && !self.admits_address(ContactKind::Phone) {
            return refuse("a code to a phone needs `phone` in addresses");
        }
        if self.is_open(FirstStep::Password) && self.addresses.is_empty() {
            return refuse("a password needs a kind of address in addresses");
        }
        if self.email_code_counts_after_external && !self.email_code_counts {
            return refuse("email_code_counts_after_external needs email_code_counts");
        }
        // The mark of a device does not live longer.
        if !(1..=i64::from(DEVICE_MARK_DAYS)).contains(&self.remember_days.unwrap_or(1)) {
            return refuse("remember_days: from 1 to 365");
        }
        if self.remember_by_default && self.remember_days.is_none() {
            return refuse("remember_by_default needs remember_days");
        }
        if !(60..=3600).contains(&self.confirmation_secs) {
            return refuse("confirmation_secs: from 60 to 3600");
        }
        if let Some(steps) = &self.confirm_with
            && (steps.is_empty() || has_repeats(steps))
        {
            return refuse("confirm_with: name every step once, and at least one");
        }
        Ok(())
    }

    /// Whether an address of this kind names anybody. Ask before looking for its owner: then a
    /// refusal says nothing about them.
    pub fn admits_address(&self, kind: ContactKind) -> bool {
        self.addresses.contains(&kind)
    }

    /// [`Self::admits_address`] as an answer to a request: [`AuthError::WayTurnedOff`].
    pub fn require_address(&self, kind: ContactKind) -> AuthResult<()> {
        if self.admits_address(kind) {
            Ok(())
        } else {
            Err(AuthError::WayTurnedOff)
        }
    }

    /// [`Self::starts_with`] as an answer to a request: [`AuthError::WayTurnedOff`].
    pub fn require_start(&self, proof: &Proof) -> AuthResult<()> {
        if self.starts_with(proof) {
            Ok(())
        } else {
            Err(AuthError::WayTurnedOff)
        }
    }

    /// Whether this way is there at all.
    pub fn is_open(&self, way: FirstStep) -> bool {
        self.ways.contains(&way)
    }

    /// Whether a sign-in may start with this.
    pub fn starts_with(&self, proof: &Proof) -> bool {
        let way = match proof {
            Proof::EmailCode => FirstStep::EmailCode,
            Proof::PhoneCode => FirstStep::PhoneCode,
            Proof::Password => FirstStep::Password,
            Proof::Passkey => FirstStep::Passkey,
            Proof::External(_) => FirstStep::External,
            Proof::Own(_) | Proof::Totp | Proof::RecoveryCode | Proof::ScreenPin => return false,
        };
        self.is_open(way)
    }

    /// Whether this counts for anything in a sign-in.
    pub(super) fn counts(&self, proof: &Proof) -> bool {
        match proof {
            Proof::EmailCode => {
                self.admits_address(ContactKind::Email)
                    && (self.email_code_counts || self.starts_with(proof))
            }
            Proof::PhoneCode => self.admits_address(ContactKind::Phone) && self.starts_with(proof),
            Proof::Totp | Proof::RecoveryCode => true,
            _ => self.starts_with(proof),
        }
    }

    pub(super) fn remembers_for(&self) -> Option<Duration> {
        self.remember_days.map(Duration::days)
    }

    /// How long a proof is fresh.
    pub const fn confirmation(&self) -> Duration {
        Duration::seconds(self.confirmation_secs)
    }
}
