//! There are finitely many cases, so all of them are compared with an oracle.
//!
//! The oracle knows no order of checks and no rules about pairs of proofs. It has a list of kits:
//! sets of proofs any of which completes a sign-in. Proofs are bits here and never the types of the
//! module, so a mistake in those does not repeat itself.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::sign_in::{
    Confirmation, Confirmed, ConfirmingStep, Decision, FirstStep, ImportantAction, Proof, Proofs,
    Remembered, SecondStep, SetUp, SignInAttempt, SignInRules, Ways, Whereabouts, confirm, decide,
};

const PASSWORD: u8 = 1;
const EMAIL: u8 = 2;
const EXTERNAL: u8 = 4;
const PASSKEY: u8 = 8;
const OWN: u8 = 16;
const TOTP: u8 = 32;
const RECOVERY: u8 = 64;
const PIN: u8 = 128;
/// What a sign-in may start with, if the project has it on.
const FIRST: u8 = PASSWORD | EMAIL | EXTERNAL | PASSKEY;
/// Whatever a person can have for signing in. An own way of the project is nothing the module knows
/// of, and a PIN is worth nothing there.
const THINGS: u8 = PASSWORD | EMAIL | EXTERNAL | PASSKEY | TOTP;

/// A person and their membership.
#[derive(Debug, Clone, Copy)]
struct Somebody {
    has: u8,
    required: bool,
}

/// The choices of a project.
#[derive(Debug, Clone, Copy)]
struct Project {
    on: u8,
    email_counts: bool,
    after_external: bool,
    passkey_required: bool,
    second_step_required: bool,
    remembers: bool,
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn each_bit(set: u8) -> impl Iterator<Item = u8> {
    (0..8).map(|at| 1 << at).filter(move |bit| set & bit != 0)
}

/// Every set made of some of these bits.
fn every_set(of: u8) -> impl Iterator<Item = u8> {
    (0..=255).filter(move |set| set & !of == 0)
}

fn proof(bit: u8) -> Proof {
    match bit {
        PASSWORD => Proof::Password,
        EMAIL => Proof::EmailCode,
        EXTERNAL => Proof::External("google".to_owned()),
        PASSKEY => Proof::Passkey,
        OWN => Proof::Own("ticket".to_owned()),
        TOTP => Proof::Totp,
        RECOVERY => Proof::RecoveryCode,
        PIN => Proof::ScreenPin,
        _ => panic!("one bit"),
    }
}

fn proofs(set: u8) -> Proofs {
    each_bit(set).map(proof).collect()
}

impl Somebody {
    fn everybody(things: u8) -> Vec<Self> {
        every_set(things)
            .flat_map(|has| [false, true].map(|required| Self { has, required }))
            .collect()
    }

    fn ways(self) -> Ways {
        let has = |bit| self.has & bit != 0;
        Ways {
            password: has(PASSWORD),
            email: has(EMAIL),
            phone: false,
            external: has(EXTERNAL),
            totp: has(TOTP),
            passkey: has(PASSKEY),
            screen_pin: has(PIN),
            second_step_required: self.required,
            only_from_trusted: false,
        }
    }
}

impl Project {
    fn all() -> Vec<Self> {
        let mut all = Vec::new();
        for on in every_set(FIRST | OWN).filter(|on| on & FIRST != 0) {
            for (email_counts, after_external) in [(false, false), (true, false), (true, true)] {
                for passkey_required in [false, true] {
                    for second_step_required in [false, true] {
                        for remembers in [false, true] {
                            all.push(Self {
                                on,
                                email_counts,
                                after_external,
                                passkey_required,
                                second_step_required,
                                remembers,
                            });
                        }
                    }
                }
            }
        }
        all
    }

    fn rules(self) -> SignInRules {
        let ways = [
            (PASSWORD, FirstStep::Password),
            (EMAIL, FirstStep::EmailCode),
            (EXTERNAL, FirstStep::External),
            (PASSKEY, FirstStep::Passkey),
            (OWN, FirstStep::Own),
        ];
        let on = |(bit, way)| (self.on & bit != 0).then_some(way);
        let rules = SignInRules {
            ways: ways.into_iter().filter_map(on).collect(),
            email_code_counts: self.email_counts,
            email_code_counts_after_external: self.after_external,
            passkey_is_required_once_added: self.passkey_required,
            second_step_required: self.second_step_required,
            remember_days: self.remembers.then_some(30),
            ..SignInRules::default()
        };
        rules.validate().unwrap();
        rules
    }

    /// Proofs that are worth something here. A number on a card never is.
    fn counting(self) -> u8 {
        let letter = if self.email_counts { EMAIL } else { 0 };
        self.on & FIRST | letter | TOTP | RECOVERY
    }

    /// Every set of proofs that completes a sign-in of somebody.
    fn kits(self, has: u8) -> Vec<u8> {
        let mut kits = vec![PASSKEY];
        for first in [PASSWORD, EMAIL, EXTERNAL] {
            kits.extend([first | TOTP, first | RECOVERY]);
        }
        if has & self.counting() & (TOTP | PASSKEY) == 0 {
            kits.push(PASSWORD | EXTERNAL);
            if self.email_counts {
                kits.push(PASSWORD | EMAIL);
            }
            if self.after_external {
                kits.push(EXTERNAL | EMAIL);
            }
        }
        kits.retain(|kit| kit & !self.counting() == 0);
        kits
    }
}

fn completes(kits: &[u8], proved: u8) -> bool {
    kits.iter().any(|kit| kit & !proved == 0)
}

/// The answer as text, with the choices in no order.
fn tell<T: std::fmt::Debug>(kind: &str, choices: impl IntoIterator<Item = T>) -> String {
    let choices: BTreeSet<String> = choices.into_iter().map(|c| format!("{c:?}")).collect();
    format!("{kind} {choices:?}")
}

/// Answers that need no text are compared without one: there are millions of them.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Enter(SecondStep),
    NothingProved,
    Choice(String),
}

fn told(decision: Decision) -> Told {
    match decision {
        Decision::Enter(step) => Told::Enter(step),
        Decision::Prove(steps) => Told::Choice(tell("prove", steps)),
        Decision::SetUp(additions) => Told::Choice(tell("set up", additions)),
        Decision::NotFromHere => Told::Choice("not from here".to_owned()),
        Decision::NothingProved => Told::NothingProved,
    }
}

/// `remembered`: the device remembers a second step that is good for this person.
fn expected(who: Somebody, project: Project, proved: u8, remembered: bool) -> Told {
    if proved & project.on & FIRST == 0 {
        return Told::NothingProved;
    }
    let kits = project.kits(who.has);
    if completes(&kits, proved) {
        return Told::Enter(SecondStep::Proved);
    }
    let passkey = who.has & project.on & PASSKEY != 0 && project.passkey_required;
    if !(who.required || project.second_step_required || who.has & TOTP != 0 || passkey) {
        return Told::Enter(SecondStep::NotNeeded);
    }
    if project.remembers && remembered {
        return Told::Enter(SecondStep::Remembered);
    }
    // A recovery code comes with the application. Nobody is sent through a provider a second time.
    let codes = if who.has & TOTP != 0 { RECOVERY } else { 0 };
    let usable = (who.has & !EXTERNAL | codes) & project.counting();
    let steps: Vec<u8> = each_bit(usable)
        .filter(|bit| completes(&kits, proved | bit))
        .collect();
    if !steps.is_empty() {
        return Told::Choice(tell("prove", steps.into_iter().map(proof)));
    }
    let password = who.has & PASSWORD == 0 && completes(&kits, proved | PASSWORD);
    let additions = [
        password.then_some(SetUp::Password),
        Some(SetUp::Totp),
        (project.on & PASSKEY != 0).then_some(SetUp::Passkey),
    ];
    Told::Choice(tell("set up", additions.into_iter().flatten()))
}

/// Every pair of a person and a project, on all cores. Returns what the checks have met.
fn for_everybody(
    things: u8,
    check: impl Fn(Somebody, Project, &SignInRules, &mut BTreeSet<String>) + Sync,
) -> BTreeSet<String> {
    let people = Somebody::everybody(things);
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    std::thread::scope(|scope| {
        let parts: Vec<_> = (0..threads)
            .map(|part| {
                let (check, people) = (&check, &people);
                scope.spawn(move || {
                    let mut met = BTreeSet::new();
                    for project in Project::all() {
                        let rules = project.rules();
                        for who in people.iter().skip(part).step_by(threads) {
                            check(*who, project, &rules, &mut met);
                        }
                    }
                    met
                })
            })
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    })
}

fn decided(
    who: Somebody,
    rules: &SignInRules,
    given: &Proofs,
    device: Option<Remembered>,
) -> Decision {
    let attempt = SignInAttempt {
        ways: who.ways(),
        proofs: given,
        from: Whereabouts::Elsewhere,
        device,
        now: now(),
    };
    decide(&attempt, rules)
}

#[test]
fn every_sign_in_is_decided_like_the_oracle_does() {
    let given: Vec<Proofs> = (0..=255).map(proofs).collect();
    let fresh = |strong| Some(Remembered { at: now(), strong });
    let met = for_everybody(THINGS, |who, project, rules, met| {
        let has_strong = who.has & project.counting() & (TOTP | PASSKEY) != 0;
        // The PIN is worth nothing here. It takes part with every other proof, but not in all sets.
        for proved in (0..128).chain([PIN, PIN | PASSWORD, PIN | TOTP]) {
            for (device, remembered) in [
                (None, false),
                (fresh(false), !has_strong),
                (fresh(true), true),
            ] {
                let answer = told(decided(who, rules, &given[usize::from(proved)], device));
                let right = expected(who, project, proved, remembered);
                assert_eq!(answer, right, "{who:?} {project:?} {proved:#b} {device:?}");
                match answer {
                    Told::Choice(text) if !met.contains(&text) => {
                        met.insert(text);
                    }
                    Told::Choice(_) => {}
                    other if met.len() < 40 => {
                        met.insert(format!("{other:?}"));
                    }
                    _ => {}
                }
            }
        }
    });
    for kind in ["Enter(Proved)", "Enter(Remembered)", "Enter(NotNeeded)"] {
        assert!(met.contains(kind), "{kind} was never met: {met:?}");
    }
    for kind in ["NothingProved", "prove", "set up"] {
        let was_met = met.iter().any(|text| text.starts_with(kind));
        assert!(was_met, "{kind} was never met: {met:?}");
    }
}

/// Whoever does what they are told comes in with the next answer. There is no dead end.
#[test]
fn every_choice_that_is_offered_leads_in() {
    let met = for_everybody(THINGS, |who, project, rules, met| {
        let entered = Decision::Enter(SecondStep::Proved);
        for first in each_bit(project.on) {
            match decided(who, rules, &proofs(first), None) {
                Decision::Prove(steps) => {
                    assert!(!steps.is_empty());
                    for step in steps {
                        let both = proofs(first).and(step.clone());
                        assert_eq!(decided(who, rules, &both, None), entered);
                        met.insert(format!("prove {step}"));
                    }
                }
                Decision::SetUp(additions) => {
                    assert!(!additions.is_empty());
                    for addition in additions {
                        let bit = match addition {
                            SetUp::Password => PASSWORD,
                            SetUp::Totp => TOTP,
                            SetUp::Passkey => PASSKEY,
                        };
                        assert_eq!(who.has & bit, 0, "{addition:?} is there already");
                        let later = Somebody {
                            has: who.has | bit,
                            ..who
                        };
                        let both = proofs(first | bit);
                        assert_eq!(decided(later, rules, &both, None), entered);
                        met.insert(format!("set up {addition:?}"));
                    }
                }
                _ => {}
            }
        }
    });
    // A passkey, two kinds of codes, a password, a letter, and three things to add.
    assert_eq!(met.len(), 8, "{met:?}");
}

/// What has let somebody in goes on doing so when they prove more.
#[test]
fn another_proof_never_closes_the_door() {
    let given: Vec<Proofs> = (0..=255).map(proofs).collect();
    for_everybody(THINGS, |who, _, rules, _| {
        let enters: Vec<bool> = (0..128)
            .map(|proved| {
                matches!(
                    decided(who, rules, &given[proved], None),
                    Decision::Enter(_)
                )
            })
            .collect();
        for (proved, _) in enters.iter().enumerate().filter(|(_, enters)| **enters) {
            for more in (0..7).map(|at| 1 << at) {
                assert!(enters[proved | more], "{who:?} {rules:?} {proved} {more}");
            }
        }
    });
}

/// Which bits the project may choose for its own actions.
const CHOICES: [(ConfirmingStep, u8); 5] = [
    (ConfirmingStep::ScreenPin, PIN),
    (ConfirmingStep::Password, PASSWORD),
    (ConfirmingStep::EmailCode, EMAIL),
    (ConfirmingStep::Totp, TOTP | RECOVERY),
    (ConfirmingStep::Passkey, PASSKEY),
];

/// Proofs any of which confirms, before the time is looked at.
fn confirming(who: Somebody, project: Project, chosen: Option<u8>) -> u8 {
    let codes = if who.has & TOTP != 0 { RECOVERY } else { 0 };
    let own = (who.has | codes) & (project.counting() | PIN);
    let by_project = own & chosen.unwrap_or(0);
    let required = who.required || project.second_step_required;
    if by_project != 0 {
        by_project
    } else if own & (TOTP | PASSKEY) != 0 {
        own & (TOTP | RECOVERY | PASSKEY)
    } else if required && own & EMAIL != 0 && project.email_counts {
        EMAIL
    } else if required {
        own & PASSWORD
    } else if own & (PASSWORD | EMAIL) != 0 {
        own & (PASSWORD | EMAIL)
    } else {
        own & EXTERNAL
    }
}

#[test]
fn every_important_action_is_decided_like_the_oracle_does() {
    let given: Vec<Proofs> = (0..=255).map(proofs).collect();
    for_everybody(THINGS | PIN, |who, project, rules, _| {
        // These choices are about signing in and change nothing here.
        if project.remembers || project.passkey_required || project.after_external {
            return;
        }
        for picked in 0..32_u8 {
            let steps = CHOICES.iter().enumerate();
            let steps = steps.filter(|(at, _)| picked & (1 << at) != 0);
            let (names, bits): (Vec<_>, Vec<_>) = steps.map(|(_, choice)| *choice).unzip();
            let chosen: u8 = bits.into_iter().sum();
            let by_pin = picked % 2 == 0;
            let rules = SignInRules {
                confirm_with: (picked != 0).then_some(names),
                address_change_by_pin: by_pin,
                ..rules.clone()
            };
            for action in [
                ImportantAction::OfProject,
                ImportantAction::OwnAddress,
                ImportantAction::OwnAccess,
            ] {
                let by_project = (action == ImportantAction::OfProject).then_some(chosen);
                let mut right = confirming(who, project, by_project);
                if action == ImportantAction::OwnAddress && by_pin {
                    right |= who.has & PIN;
                }
                let any_provider = |bit| match bit {
                    EXTERNAL => Proof::External(String::new()),
                    bit => proof(bit),
                };
                let asked = if right == 0 {
                    let passkey = (project.on & PASSKEY != 0).then_some(SetUp::Passkey);
                    tell("set up", [SetUp::Totp].into_iter().chain(passkey))
                } else {
                    tell("prove", each_bit(right).map(any_provider))
                };
                // One proof at a time, everything together, and nothing.
                for proved in (0..8).map(|at| 1 << at).chain([0, 255]) {
                    let last = Confirmation {
                        proofs: &given[usize::from(proved)],
                        at: now(),
                    };
                    let answer = match confirm(action, who.ways(), &rules, last, now()) {
                        Confirmed::Yes => None,
                        Confirmed::Prove(steps) => Some(tell("prove", steps)),
                        Confirmed::SetUp(additions) => Some(tell("set up", additions)),
                    };
                    let expected = (proved & right == 0).then_some(&asked);
                    assert_eq!(
                        answer.as_ref(),
                        expected,
                        "{who:?} {rules:?} {action:?} {proved}"
                    );
                }
            }
        }
    });
}

/// The edges of time, one second to each side.
#[test]
fn memories_and_confirmations_end_on_time() {
    let staff = Somebody {
        has: PASSWORD | EMAIL,
        required: true,
    };
    let rules = SignInRules::default();
    let days = 30 * 86_400;
    for (age, is_good) in [
        (-31, false),
        (-30, true),
        (0, true),
        (days - 1, true),
        (days, false),
    ] {
        let device = Some(Remembered {
            at: now() - Duration::seconds(age),
            strong: false,
        });
        let decision = decided(staff, &rules, &proofs(PASSWORD), device);
        let remembered = decision == Decision::Enter(SecondStep::Remembered);
        assert_eq!(remembered, is_good, "{age}");
    }
    for (age, is_good) in [(-31, false), (-30, true), (299, true), (300, false)] {
        let last = Confirmation {
            proofs: &proofs(EMAIL),
            at: now() - Duration::seconds(age),
        };
        let action = ImportantAction::OwnAccess;
        let answer = confirm(action, staff.ways(), &rules, last, now());
        assert_eq!(answer == Confirmed::Yes, is_good, "{age}");
    }
}
