//! The decision itself.

use chrono::{DateTime, Duration, Utc};

use super::place::Whereabouts;
use super::proof::{Proof, Proofs};
use super::rules::{ConfirmingStep, SignInRules};

/// Clocks of two copies of the server may differ by this much.
const CLOCK_SKEW: Duration = Duration::seconds(30);

/// What a person has, and what their membership asks of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ways {
    pub password: bool,
    /// An address the person has proved.
    pub email: bool,
    /// A phone number the person has proved.
    pub phone: bool,
    /// Accounts at external providers that sign in.
    pub external: bool,
    pub totp: bool,
    pub passkey: bool,
    /// A PIN of the screen.
    pub screen_pin: bool,
    /// The membership requires a second step.
    pub second_step_required: bool,
    /// The membership works only from a trusted place.
    pub only_from_trusted: bool,
}

impl Ways {
    /// A passkey, or codes from an application.
    pub const fn has_strong(self) -> bool {
        self.totp || self.passkey
    }

    /// Whether the person has the thing this proof comes from.
    const fn can(self, proof: &Proof) -> bool {
        match proof {
            Proof::Password => self.password,
            Proof::EmailCode => self.email,
            Proof::PhoneCode => self.phone,
            Proof::External(_) => self.external,
            Proof::Own(_) => false,
            Proof::Totp | Proof::RecoveryCode => self.totp,
            Proof::Passkey => self.passkey,
            Proof::ScreenPin => self.screen_pin,
        }
    }

    /// Without what the project has turned off. Somebody whose only passkey does not count here has
    /// no strong way here.
    fn that_count(self, rules: &SignInRules) -> Self {
        Self {
            password: self.password && rules.counts(&Proof::Password),
            email: self.email && rules.counts(&Proof::EmailCode),
            phone: self.phone && rules.counts(&Proof::PhoneCode),
            external: self.external && rules.counts(&Proof::External(String::new())),
            passkey: self.passkey && rules.counts(&Proof::Passkey),
            ..self
        }
    }
}

/// A second step this device has seen before. The caller has checked that it was this person, and
/// that nothing has signed them out everywhere since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remembered {
    pub at: DateTime<Utc>,
    /// It was a passkey or a code from an application.
    pub strong: bool,
}

/// A sign-in after some proof has been checked.
#[derive(Debug, Clone, Copy)]
pub struct SignInAttempt<'a> {
    pub ways: Ways,
    pub proofs: &'a Proofs,
    pub from: Whereabouts,
    pub device: Option<Remembered>,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Decision {
    Enter(SecondStep),
    /// Any one of these completes the sign-in.
    Prove(Vec<Proof>),
    /// The person has nothing to do a second step with. Any one of these, once added, completes it.
    SetUp(Vec<SetUp>),
    /// This membership does not work from here.
    NotFromHere,
    /// Nothing that starts a sign-in has been proved.
    NothingProved,
}

/// How a sign-in got past the second step. The session has to say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondStep {
    Proved,
    /// The device remembers one. An important action asks for it anyway.
    Remembered,
    NotNeeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetUp {
    /// Only for somebody who has none at all.
    Password,
    Totp,
    Passkey,
}

impl SetUp {
    /// Stable name for HTTP responses.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Passkey => "passkey",
        }
    }
}

/// Decide what follows from what has been proved.
pub fn decide(attempt: &SignInAttempt<'_>, rules: &SignInRules) -> Decision {
    let ways = attempt.ways.that_count(rules);
    let counts = |proof: &&Proof| rules.counts(proof);
    let proofs: &Proofs = &attempt.proofs.iter().filter(counts).cloned().collect();
    if !proofs.iter().any(|proof| rules.starts_with(proof)) {
        return Decision::NothingProved;
    }
    // Before the second step: nobody should get a letter only to be refused after it.
    if !attempt.from.lets_in(ways.only_from_trusted) {
        return Decision::NotFromHere;
    }
    if is_complete(ways, rules, proofs) {
        return Decision::Enter(SecondStep::Proved);
    }
    let is_needed = rules.second_step_required
        || ways.second_step_required
        || ways.totp
        || (ways.passkey && rules.passkey_is_required_once_added);
    if !is_needed {
        return Decision::Enter(SecondStep::NotNeeded);
    }
    if is_remembered(attempt.device, ways, rules, attempt.now) {
        return Decision::Enter(SecondStep::Remembered);
    }
    let completes = |proof: &Proof| is_complete(ways, rules, &proofs.clone().and(proof.clone()));
    let steps: Vec<Proof> = [
        Proof::Passkey,
        Proof::Totp,
        Proof::RecoveryCode,
        Proof::Password,
        Proof::EmailCode,
    ]
    .into_iter()
    .filter(|proof| ways.can(proof) && completes(proof))
    .collect();
    if !steps.is_empty() {
        return Decision::Prove(steps);
    }
    let mut additions = Vec::with_capacity(3);
    // Somebody who has a password would have been asked for it above.
    if rules.counts(&Proof::Password) && completes(&Proof::Password) {
        additions.push(SetUp::Password);
    }
    additions.extend(strong_additions(rules));
    Decision::SetUp(additions)
}

/// What makes a second step possible for anybody.
fn strong_additions(rules: &SignInRules) -> Vec<SetUp> {
    let passkey = rules.counts(&Proof::Passkey).then_some(SetUp::Passkey);
    std::iter::once(SetUp::Totp).chain(passkey).collect()
}

/// Two steps have been done. Everything here counts, and one of the proofs starts a sign-in.
fn is_complete(ways: Ways, rules: &SignInRules, proofs: &Proofs) -> bool {
    if proofs.has_strong() {
        return true;
    }
    if ways.has_strong() {
        return false;
    }
    let password = proofs.contains(&Proof::Password);
    let email = proofs.contains(&Proof::EmailCode) && rules.email_code_counts;
    (password && (email || proofs.has_external()))
        || (email && proofs.has_external() && rules.email_code_counts_after_external)
}

fn is_remembered(
    device: Option<Remembered>,
    ways: Ways,
    rules: &SignInRules,
    now: DateTime<Utc>,
) -> bool {
    let (Some(device), Some(term)) = (device, rules.remembers_for()) else {
        return false;
    };
    is_within(device.at, term, now) && (device.strong || !ways.has_strong())
}

/// A time ahead of the clock is not fresh, it is wrong.
fn is_within(at: DateTime<Utc>, term: Duration, now: DateTime<Utc>) -> bool {
    let age = now.signed_duration_since(at);
    age >= -CLOCK_SKEW && age < term
}

/// What a session proved last, and when.
#[derive(Debug, Clone, Copy)]
pub struct Confirmation<'a> {
    pub proofs: &'a Proofs,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Confirmed {
    Yes,
    /// Any one of these, proved now.
    Prove(Vec<Proof>),
    /// A second step is required and the person has none.
    SetUp(Vec<SetUp>),
}

/// What is about to be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportantAction {
    /// A change of how the person signs in: a password, a second step, the PIN itself. The rules of
    /// the project do not weaken it: a PIN of six digits would become a way to everything else.
    OwnAccess,
    /// A change of an address. It is access as well, and only
    /// [`SignInRules::address_change_by_pin`] makes it easier. The former address is told anyway.
    OwnAddress,
    /// Whatever the project calls important.
    OfProject,
}

/// Whether an important action may go on. What a device remembers does not help here.
///
/// Unless the project has chosen otherwise, the person proves the strongest thing they have.
/// Somebody without a second step proves the first one again.
pub fn confirm(
    action: ImportantAction,
    ways: Ways,
    rules: &SignInRules,
    last: Confirmation<'_>,
    now: DateTime<Utc>,
) -> Confirmed {
    let ways = ways.that_count(rules);
    let chosen = match action {
        ImportantAction::OfProject => chosen_steps(ways, rules),
        ImportantAction::OwnAccess | ImportantAction::OwnAddress => Vec::new(),
    };
    let mut steps = if chosen.is_empty() {
        strongest_steps(ways, rules)
    } else {
        chosen
    };
    let by_pin = action == ImportantAction::OwnAddress && rules.address_change_by_pin;
    if by_pin && ways.screen_pin {
        steps.push(Proof::ScreenPin);
    }
    let external = Proof::External(String::new());
    let given = |step: &Proof| {
        if *step == external {
            last.proofs.has_external()
        } else {
            last.proofs.contains(step)
        }
    };
    if is_within(last.at, rules.confirmation(), now) && steps.iter().any(given) {
        return Confirmed::Yes;
    }
    if steps.is_empty() {
        Confirmed::SetUp(strong_additions(rules))
    } else {
        Confirmed::Prove(steps)
    }
}

/// What the project has chosen and the person has.
fn chosen_steps(ways: Ways, rules: &SignInRules) -> Vec<Proof> {
    let steps = rules.confirm_with.iter().flatten();
    steps
        .flat_map(|step| match step {
            ConfirmingStep::ScreenPin => vec![Proof::ScreenPin],
            ConfirmingStep::Password => vec![Proof::Password],
            ConfirmingStep::EmailCode => vec![Proof::EmailCode],
            ConfirmingStep::Totp => vec![Proof::Totp, Proof::RecoveryCode],
            ConfirmingStep::Passkey => vec![Proof::Passkey],
        })
        .filter(|proof| ways.can(proof))
        .collect()
}

/// [`Proof::External`] here has no provider: any account of the person will do.
fn strongest_steps(ways: Ways, rules: &SignInRules) -> Vec<Proof> {
    let available = |steps: &[Proof]| -> Vec<Proof> {
        let has = |proof: &&Proof| ways.can(proof);
        steps.iter().filter(has).cloned().collect()
    };
    if ways.has_strong() {
        return available(&[Proof::Passkey, Proof::Totp, Proof::RecoveryCode]);
    }
    if ways.second_step_required || rules.second_step_required {
        if ways.email && rules.email_code_counts {
            return vec![Proof::EmailCode];
        }
        return available(&[Proof::Password]);
    }
    let steps = available(&[Proof::Password, Proof::EmailCode, Proof::PhoneCode]);
    if steps.is_empty() {
        // Somebody who only ever comes through a provider goes through it once more.
        return available(&[Proof::External(String::new())]);
    }
    steps
}
