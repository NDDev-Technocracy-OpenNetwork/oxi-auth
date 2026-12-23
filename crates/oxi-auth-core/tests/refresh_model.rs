//! Random histories of a phone, a thief and a clock against a reference that replays the log.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use oxi_auth_core::refresh::{
    RefreshDecision, RefreshLimits, RefreshRow, RefreshTheftReason, RefreshToken,
};
use oxi_auth_core::{OsEntropy, SealingKey, SealingKeyRing, SecretString};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use uuid::Uuid;

const SITE: &str = "https://a.example";
const FREE: TimeDelta = TimeDelta::seconds(10);
const WINDOW: TimeDelta = TimeDelta::minutes(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    Rotated,
    Repeated,
    Closed(Reason),
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    Late,
    TooMany,
    Old,
}

/// The number a genuine token carries, next to its text.
#[derive(Clone)]
struct Copy {
    number: i64,
    text: String,
}

struct Server {
    row: RefreshRow,
    ring: SealingKeyRing,
    keys: u8,
    now: DateTime<Utc>,
}

impl Server {
    fn new() -> Self {
        let now = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap();
        Self {
            row: RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, now).unwrap(),
            ring: SealingKeyRing::new(SealingKey::from_bytes("k0", [1; 32]).unwrap()),
            keys: 0,
            now,
        }
    }

    fn live(&self) -> Copy {
        Copy {
            number: self.row.stored().counter,
            text: self
                .row
                .issue(&self.ring)
                .unwrap()
                .expose_secret()
                .to_owned(),
        }
    }

    fn change_key(&mut self) {
        self.keys += 1;
        let next = SealingKey::from_bytes(format!("k{}", self.keys), [self.keys + 1; 32]);
        self.ring.rotate(next.unwrap()).unwrap();
    }

    fn present(&mut self, text: &str) -> (Outcome, Option<Copy>) {
        let Ok(token) = RefreshToken::parse(&SecretString::from(text)) else {
            return (Outcome::Refused, None);
        };
        let decision = match self.row.verify(&token, &self.ring, SITE) {
            Ok(verified) => verified.decide(&RefreshLimits::default(), self.now),
            Err(refusal) => RefreshDecision::Refused(refusal),
        };
        match decision {
            RefreshDecision::Rotate(next) => {
                self.row = next;
                (Outcome::Rotated, Some(self.live()))
            }
            RefreshDecision::Repeat(next) => {
                self.row = next;
                (Outcome::Repeated, Some(self.live()))
            }
            RefreshDecision::Theft(theft) => {
                let mut stored = self.row.stored().clone();
                stored.closed = true;
                self.row = RefreshRow::from_stored(stored).unwrap();
                let reason = match theft.reason {
                    RefreshTheftReason::LateRepeat => Reason::Late,
                    RefreshTheftReason::TooManyRepeats => Reason::TooMany,
                    RefreshTheftReason::OldToken => Reason::Old,
                    RefreshTheftReason::OtherSender => panic!("only a store finds it"),
                };
                (Outcome::Closed(reason), None)
            }
            RefreshDecision::Refused(_) => (Outcome::Refused, None),
        }
    }
}

struct Event {
    number: i64,
    at: DateTime<Utc>,
    outcome: Outcome,
}

/// Knows no counters: every answer is worked out from the whole history.
#[derive(Default)]
struct Reference(Vec<Event>);

impl Reference {
    fn closed(&self) -> bool {
        self.0
            .iter()
            .any(|e| matches!(e.outcome, Outcome::Closed(_)))
    }

    fn expect(&self, number: i64, at: DateTime<Utc>) -> Outcome {
        if self.closed() {
            return Outcome::Refused;
        }
        let rotation = |n: i64| {
            self.0
                .iter()
                .find(|e| e.number == n && e.outcome == Outcome::Rotated)
        };
        let Some(own) = rotation(number) else {
            return Outcome::Rotated;
        };
        if rotation(number + 1).is_some() {
            return Outcome::Closed(Reason::Old);
        }
        let far = |time: DateTime<Utc>| time > own.at + FREE || time < own.at - FREE;
        if !far(at) {
            return Outcome::Repeated;
        }
        if at > own.at + WINDOW {
            return Outcome::Closed(Reason::Late);
        }
        let repeats = self
            .0
            .iter()
            .filter(|e| e.number == number && e.outcome == Outcome::Repeated && far(e.at));
        if repeats.count() == 3 {
            Outcome::Closed(Reason::TooMany)
        } else {
            Outcome::Repeated
        }
    }

    /// The promise about a thief from the module description, checked on the history alone.
    fn check_promise(&self, clock_goes_back: bool, context: &str) {
        let mut rounds: BTreeMap<i64, Vec<&Event>> = BTreeMap::new();
        for event in &self.0 {
            if event.outcome != Outcome::Refused {
                rounds.entry(event.number).or_default().push(event);
            }
        }
        for (number, round) in rounds {
            let rotated = round[0].at;
            let away = |e: &&&Event| (e.at - rotated).abs() > FREE;
            let gave_token = |e: &&&Event| !matches!(e.outcome, Outcome::Closed(_));
            let counted = round[1..].iter().filter(gave_token).filter(away).count();
            assert!(
                counted <= 3,
                "{context}: number {number} repeated {counted} times"
            );
            // Whoever holds the copies: presented further apart than the window means closed.
            let last = round.iter().map(|e| e.at).max().unwrap();
            if !clock_goes_back && last - rotated > WINDOW {
                assert!(self.closed(), "{context}: number {number} went unnoticed");
            }
        }
    }
}

fn pass_time(rng: &mut StdRng, clock_goes_back: bool) -> TimeDelta {
    let step = *[
        0, 1, 4, 9, 10, 11, 15, 20, 30, 60, 120, 299, 300, 301, 3600, 86_400,
    ]
    .choose(rng)
    .unwrap();
    let step = TimeDelta::seconds(step) + TimeDelta::milliseconds(rng.gen_range(0..2));
    if clock_goes_back && rng.gen_bool(0.4) {
        -step
    } else {
        step
    }
}

fn play(seed: u64, clock_goes_back: bool, seen: &mut BTreeMap<Outcome, u32>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut server = Server::new();
    let mut reference = Reference::default();
    let mut phone = server.live();
    let mut thief: Vec<Copy> = Vec::new();
    let mut after_close = 0;

    for step in 0..60 {
        let context = format!("seed {seed}, step {step}");
        if reference.closed() {
            after_close += 1;
            if after_close > 10 {
                break;
            }
        }
        let (copy, by_phone) = match rng.gen_range(0..20) {
            0..=5 => {
                server.now += pass_time(&mut rng, clock_goes_back);
                continue;
            }
            6 => {
                thief.push(phone.clone());
                continue;
            }
            7 if server.keys < 5 => {
                server.change_key();
                continue;
            }
            8 => {
                // A stranger spoils a real token: refused, and the row stays as it was.
                let mut raw = URL_SAFE_NO_PAD.decode(&phone.text).unwrap();
                let bit = rng.gen_range(0..raw.len() * 8);
                raw[bit / 8] ^= 1 << (bit % 8);
                let before = format!("{:?}", server.row);
                let (outcome, _) = server.present(&URL_SAFE_NO_PAD.encode(raw));
                assert_eq!(outcome, Outcome::Refused, "{context}");
                assert_eq!(before, format!("{:?}", server.row), "{context}");
                continue;
            }
            9..=11 if !thief.is_empty() => {
                // Mostly the freshest copy, sometimes any older one.
                let index = if rng.gen_bool(0.7) {
                    thief.len() - 1
                } else {
                    rng.gen_range(0..thief.len())
                };
                (thief[index].clone(), false)
            }
            _ => (phone.clone(), true),
        };

        let expected = reference.expect(copy.number, server.now);
        let (outcome, answer) = server.present(&copy.text);
        assert_eq!(outcome, expected, "{context}: number {}", copy.number);
        *seen.entry(outcome).or_default() += 1;
        reference.0.push(Event {
            number: copy.number,
            at: server.now,
            outcome,
        });
        reference.check_promise(clock_goes_back, &context);
        if let Some(answer) = answer {
            assert_eq!(answer.number, copy.number + 1, "{context}");
            if !by_phone {
                thief.push(answer);
            } else if rng.gen_bool(0.5) {
                phone = answer;
            }
        }
    }
}

const ALL: [Outcome; 6] = [
    Outcome::Rotated,
    Outcome::Repeated,
    Outcome::Closed(Reason::Late),
    Outcome::Closed(Reason::TooMany),
    Outcome::Closed(Reason::Old),
    Outcome::Refused,
];

#[test]
fn histories_match_the_reference_and_keep_the_promise_about_a_thief() {
    for clock_goes_back in [false, true] {
        let mut seen = BTreeMap::new();
        for seed in 0..5000 {
            play(seed, clock_goes_back, &mut seen);
        }
        println!("clock goes back: {clock_goes_back}, {seen:?}");
        for outcome in ALL {
            let times = seen.get(&outcome).copied().unwrap_or_default();
            assert!(times > 100, "{outcome:?} was reached only {times} times");
        }
    }
}

/// A phone that sends up to five requests at once and repeats a lost answer up to three times
/// within the window is never signed out, also when the server key changes.
#[test]
fn honest_phone_is_never_signed_out() {
    for seed in 0..1000 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut server = Server::new();
        let mut phone = server.live();
        for round in 0..30 {
            let context = format!("seed {seed}, round {round}");
            server.now += TimeDelta::seconds(rng.gen_range(0..3_000_000));
            if server.keys < 200 && rng.gen_bool(0.2) {
                server.change_key();
            }
            let rotated = server.now;
            let mut answer = None;
            for _ in 0..rng.gen_range(1..=5) {
                // Clocks of the replicas differ by less than the first ten seconds.
                server.now = rotated + TimeDelta::milliseconds(rng.gen_range(-4_000..=4_000));
                let (_, copy) = server.present(&phone.text);
                answer = Some(copy.unwrap_or_else(|| panic!("{context}: burst")));
            }
            let mut waits: Vec<i64> = (0..rng.gen_range(0..=3))
                .map(|_| rng.gen_range(0..=290))
                .collect();
            waits.sort_unstable();
            for wait in waits {
                server.now = rotated + TimeDelta::seconds(wait);
                let (_, copy) = server.present(&phone.text);
                answer = Some(copy.unwrap_or_else(|| panic!("{context}: repeat")));
            }
            phone = answer.unwrap();
        }
        assert_eq!(server.row.stored().counter, 31);
    }
}
