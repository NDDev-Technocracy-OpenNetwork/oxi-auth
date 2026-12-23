//! Random histories: every answer and everything written against the oracle.

use rand::Rng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use uuid::Uuid;

use super::commands::{Accept, Command, DOCUMENTS, LANGUAGES, PEOPLE, Rule, Who, Whose};
use super::numbered::{all_met, run, setting};
use super::oracle::Log;
use super::store::{Store, key};

const STEPS: usize = 45;
const BROWSERS: usize = 3;

fn one<T: Copy>(rng: &mut StdRng, items: &[T]) -> T {
    *items.choose(rng).expect("something to choose from")
}

pub fn people() -> Vec<Uuid> {
    (0..PEOPLE as u128)
        .map(|n| Uuid::from_u128(0xaaaa_0000 + n))
        .collect()
}

/// Writes a history step by step. Looks at the oracle only to aim: most commands should have a
/// chance, and most mistakes should be near misses.
struct Writer {
    log: Log,
    history: Vec<Command>,
    requests: u32,
}

impl Writer {
    fn request(&mut self) -> u32 {
        self.requests += 1;
        self.requests
    }

    fn person(&self, rng: &mut StdRng) -> usize {
        if rng.gen_ratio(1, 15) {
            rng.gen_range(0..PEOPLE)
        } else {
            one(rng, &self.log.people_apart())
        }
    }

    fn who(&self, rng: &mut StdRng) -> Who {
        if rng.gen_ratio(3, 4) {
            return Who::Oneself;
        }
        Who::For {
            parent: rng.gen_range(0..PEOPLE),
            until: self.log.hour + one(rng, &[0, 1, 5, 40]),
        }
    }

    fn accept(&mut self, rng: &mut StdRng) -> Accept {
        let document = rng.gen_range(0..DOCUMENTS);
        let known = self.log.editions[document].len();
        let version = match rng.gen_range(0..10) {
            0 => rng.gen_range(0..=known + 1),
            1 => known,
            _ => self.log.shown(document).unwrap_or(known),
        };
        Accept {
            request: self.request(),
            document,
            version,
            language: one(rng, &[0, 0, 0, 1, 1, 2]),
            who: self.who(rng),
        }
    }

    /// An earlier request again: exactly, for another person, or changed a little.
    fn again(&self, rng: &mut StdRng) -> Option<Command> {
        let told: Vec<Command> = self
            .history
            .iter()
            .filter(|command| {
                matches!(
                    command,
                    Command::Accept { .. } | Command::Withdraw { .. } | Command::AcceptEarly { .. }
                )
            })
            .copied()
            .collect();
        let mut command = *told.choose(rng)?;
        let spoil = rng.gen_range(0..8);
        match &mut command {
            Command::Accept { person, what } => match spoil {
                0 => *person = rng.gen_range(0..PEOPLE),
                1 => what.language = (what.language + 1) % LANGUAGES.len(),
                2 => what.document = 1 - what.document,
                3 => what.who = self.who(rng),
                _ => {}
            },
            Command::Withdraw {
                person,
                document,
                who,
                rule,
                ..
            } => match spoil {
                0 => *person = rng.gen_range(0..PEOPLE),
                1 => *document = 1 - *document,
                2 => *who = self.who(rng),
                3 => *rule = one(rng, &[Rule::Optional, Rule::Mandatory, Rule::NotNow]),
                _ => {}
            },
            Command::AcceptEarly { browser, what } => match spoil {
                0 => *browser = rng.gen_range(0..BROWSERS),
                1 => what.language = (what.language + 1) % LANGUAGES.len(),
                _ => {}
            },
            _ => {}
        }
        Some(command)
    }

    fn joining(&self, rng: &mut StdRng) -> Command {
        let apart = self.log.people_apart();
        let kept = one(rng, &apart);
        let joined = one(rng, &apart);
        if rng.gen_ratio(2, 5) && !self.log.joined.is_empty() {
            Command::Separate
        } else if kept == joined {
            Command::Wait { hours: 1 }
        } else {
            Command::Join { kept, joined }
        }
    }

    fn next(&mut self, rng: &mut StdRng) -> Command {
        match rng.gen_range(0..40) {
            0..=2 => Command::Publish {
                document: rng.gen_range(0..DOCUMENTS),
                again: rng.gen_ratio(2, 3),
                delay: one(rng, &[0, 0, 0, 2, 5]),
                lasts_days: one(rng, &[None, None, Some(1), Some(1), Some(2), Some(0)]),
                languages: one(rng, &[0, 1, 2, 2, 3]),
            },
            3 | 4 => {
                let document = rng.gen_range(0..DOCUMENTS);
                Command::Translate {
                    document,
                    version: rng.gen_range(0..=self.log.editions[document].len()),
                    language: rng.gen_range(0..LANGUAGES.len()),
                    other: rng.gen_ratio(1, 3),
                }
            }
            5..=13 => Command::Accept {
                person: self.person(rng),
                what: self.accept(rng),
            },
            14..=19 => Command::Withdraw {
                person: self.person(rng),
                request: self.request(),
                document: rng.gen_range(0..DOCUMENTS),
                who: self.who(rng),
                rule: one(rng, &[Rule::Optional, Rule::Mandatory, Rule::NotNow]),
            },
            20..=22 => {
                let what = self.accept(rng);
                let known: Vec<usize> = self.log.browsers.iter().map(|(b, _)| *b).collect();
                Command::AcceptEarly {
                    browser: known
                        .choose(rng)
                        .copied()
                        .filter(|_| rng.gen_ratio(1, 2))
                        .unwrap_or(rng.gen_range(0..BROWSERS)),
                    what: Accept {
                        who: if rng.gen_ratio(1, 12) {
                            what.who
                        } else {
                            Who::Oneself
                        },
                        ..what
                    },
                }
            }
            23..=25 => Command::Claim {
                person: self.person(rng),
                browser: rng.gen_range(0..BROWSERS),
                wrong_secret: rng.gen_ratio(1, 6),
            },
            26..=28 => self.joining(rng),
            29..=31 => self.again(rng).unwrap_or(Command::Wait { hours: 1 }),
            32..=35 => Command::Due {
                person: self.person(rng),
                whose: one(rng, &[Whose::Person, Whose::Anyone, Whose::Representative]),
                mandatory: [rng.gen_ratio(1, 2), rng.gen_ratio(1, 2)],
            },
            _ => Command::Wait {
                hours: one(rng, &[1, 1, 2, 5, 24]),
            },
        }
    }
}

pub fn random_history(rng: &mut StdRng) -> Vec<Command> {
    let mut writer = Writer {
        log: Log::default(),
        history: vec![],
        requests: 0,
    };
    // Both documents exist from the start in most histories.
    for document in 0..DOCUMENTS {
        if rng.gen_ratio(9, 10) {
            let command = Command::Publish {
                document,
                again: true,
                delay: 0,
                lasts_days: one(rng, &[None, Some(1)]),
                languages: 2,
            };
            writer.log.expect(&command);
            writer.history.push(command);
        }
    }
    while writer.history.len() < STEPS {
        let command = writer.next(rng);
        writer.log.expect(&command);
        writer.history.push(command);
    }
    writer.history
}

/// Runs the history on both sides. Returns the words that were met or the first difference.
fn play(history: &[Command]) -> Result<Vec<String>, String> {
    let (mut store, mut log) = (Store::with(people()), Log::default());
    let mut met = vec![];
    for command in history {
        // A shortened history may lose the joining that this one undoes or stands on.
        let possible = match command {
            Command::Join { kept, joined } => {
                kept != joined && !log.is_joined_away(*kept) && !log.is_joined_away(*joined)
            }
            Command::Separate => !log.joined.is_empty(),
            _ => true,
        };
        if !possible {
            continue;
        }
        let expected = log.expect(command);
        let told = store.carry_out(command);
        if told != expected {
            return Err(format!("{command:?}\nanswer {told}\noracle {expected}"));
        }
        same_state(&mut store, &log).map_err(|why| format!("after {command:?}\n{why}"))?;
        for word in words(command, &told) {
            met.push(word);
        }
    }
    Ok(met)
}

/// Whatever the command was, everybody has as many rows as words, and every consent holds or not.
fn same_state(store: &mut Store, log: &Log) -> Result<(), String> {
    for person in 0..PEOPLE {
        if store.words_of(person) != log.words_of(person) {
            return Err(format!(
                "person {person} has {} rows, oracle {}",
                store.words_of(person),
                log.words_of(person)
            ));
        }
        for document in 0..DOCUMENTS {
            let published = store.document(document);
            let now = super::store::at(store.hour);
            let consents = store.consents(person);
            let anyone = oxi_auth_core::consent::WhoseWord::Anyone;
            let entry = consents.acceptance(&published, anyone, now);
            if entry.is_some_and(|entry| entry.document != key(document)) {
                return Err("another document".into());
            }
            if entry.is_some() != log.holds(person, document) {
                return Err(format!("person {person}, document {document}: {entry:?}"));
            }
        }
    }
    Ok(())
}

fn words(command: &Command, told: &str) -> Vec<String> {
    let name = match command {
        Command::Publish { .. } => "publish",
        Command::Translate { .. } => "translate",
        Command::Accept { .. } => "accept",
        Command::Withdraw { .. } => "withdraw",
        Command::AcceptEarly { .. } => "early",
        Command::Claim { .. } => "claim",
        Command::Due { .. } => {
            let whys = [
                "never",
                "withdrawn",
                "new version",
                "ended",
                "other speaker",
            ];
            let met = whys.iter().filter(|why| told.contains(**why));
            let mut met: Vec<String> = met.map(|why| format!("due: {why}")).collect();
            if told == "mandatory: optional:" {
                met.push("due: nothing".into());
            }
            if told == "not published" {
                met.push("due: not published".into());
            }
            return met;
        }
        _ => return vec![],
    };
    vec![format!("{name}: {told}")]
}

/// Drops commands one at a time while the difference stays.
fn shrink(mut history: Vec<Command>) -> Vec<Command> {
    let mut at = 0;
    while at < history.len() {
        let mut shorter = history.clone();
        shorter.remove(at);
        if play(&shorter).is_err() {
            history = shorter;
            at = 0;
        } else {
            at += 1;
        }
    }
    history
}

#[test]
fn random_histories_agree_with_the_oracle() {
    let count = setting("CONSENT_HISTORIES").unwrap_or(2_000);
    let met = run("histories", "CONSENT_SEED", count, |rng| {
        let history = random_history(rng);
        play(&history).map_err(|_| {
            let short = shrink(history);
            let why = play(&short).expect_err("still wrong");
            let lines: String = short
                .iter()
                .map(|command| format!("  {command:?}\n"))
                .collect();
            format!("{why}\nthe whole history:\n{lines}")
        })
    });
    let kinds = [
        "publish: published",
        "publish: no texts",
        "publish: bad term",
        "publish: corrects nothing",
        "publish: before earlier",
        "translate: added",
        "translate: repeated",
        "translate: text taken",
        "translate: no such version",
        "accept: accepted",
        "accept: repeated",
        "accept: request taken",
        "accept: outdated",
        "accept: no such version",
        "accept: no such text",
        "accept: own representative",
        "accept: representation ended",
        "accept: clock behind",
        "withdraw: optional",
        "withdraw: mandatory",
        "withdraw: optional repeated",
        "withdraw: mandatory repeated",
        "withdraw: not now",
        "withdraw: nothing stands",
        "withdraw: request taken",
        "withdraw: own representative",
        "withdraw: representation ended",
        "early: accepted",
        "early: repeated",
        "early: request taken",
        "early: nothing pending",
        "early: representative without account",
        "claim: claimed 1",
        "claim: claimed 2",
        "claim: nothing pending",
        "due: nothing",
        "due: never",
        "due: withdrawn",
        "due: new version",
        "due: ended",
        "due: other speaker",
        "due: not published",
    ];
    if count >= 2_000 {
        all_met(&met, &kinds);
    }
}
