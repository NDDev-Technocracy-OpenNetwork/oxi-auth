//! Writes random histories. The same ones go through the bare decisions here and through the tables
//! of `oxi-auth-pg`.

use rand::Rng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;

use super::commands::{
    AGENTS, Claim, Command, Id, Member, PEOPLE, PLACES, Request, SERVICE, SUBJECTS, Spoil,
    Submission, root_of,
};
use super::oracle::Log;

const STEPS: usize = 40;

fn one<T: Clone>(rng: &mut StdRng, items: &[T]) -> T {
    items.choose(rng).expect("something to choose from").clone()
}

/// Writes a history step by step. Looks at the oracle only to aim: most commands should have a
/// chance, and most mistakes should be near misses.
struct Writer {
    log: Log,
    history: Vec<Command>,
    hour: i64,
}

impl Writer {
    fn requests(&self) -> Vec<Request> {
        let asked = self.history.iter().filter_map(|command| match command {
            Command::Issue(request) => Some(request.clone()),
            _ => None,
        });
        asked.collect()
    }

    fn submissions(&self) -> Vec<Submission> {
        let asked = self.history.iter().filter_map(|command| match command {
            Command::Submit(submission) => Some(*submission),
            _ => None,
        });
        asked.collect()
    }

    /// Usually the agent that works on the subject now, sometimes an earlier one or an impostor.
    fn agent(&self, rng: &mut StdRng, subject: usize) -> Option<Claim> {
        let elsewhere = rng.gen_ratio(1, 15);
        let of = if elsewhere {
            rng.gen_range(0..SUBJECTS.len())
        } else {
            subject
        };
        let fates = self.log.fates(of);
        let fate = if rng.gen_ratio(3, 4) {
            fates.last()
        } else {
            fates.choose(rng)
        }?;
        let impostor = rng.gen_ratio(1, 12);
        Some(Claim::Agent {
            agent: if impostor {
                one(rng, &AGENTS).0
            } else {
                fate.request.agent
            },
            delegation: fate.request.id,
            generation: fate.generation + i64::from(rng.gen_ratio(1, 20)),
        })
    }

    fn who(&self, rng: &mut StdRng, subject: usize) -> Claim {
        match rng.gen_range(0..10) {
            0 | 1 => Claim::Person(one(rng, &PEOPLE)),
            2 => Claim::Service,
            3 if rng.gen_ratio(1, 2) => Claim::Operator,
            3 => Claim::System,
            _ => self.agent(rng, subject).unwrap_or(Claim::Service),
        }
    }

    fn issue(&self, rng: &mut StdRng) -> Command {
        let known = self.requests();
        if !known.is_empty() && rng.gen_ratio(1, 5) {
            let mut request = one(rng, &known);
            match rng.gen_range(0..10) {
                0 => request.person = one(rng, &PEOPLE),
                1 => request.agent = one(rng, &AGENTS).0,
                2 => request.until += 1,
                3 => request.codes = vec!["work.do"],
                4 => request.subject = rng.gen_range(0..SUBJECTS.len()),
                5 => request.fresh = !request.fresh,
                _ => {}
            }
            return Command::Issue(request);
        }
        let subject = rng.gen_range(0..SUBJECTS.len());
        let here: Vec<Id> = AGENTS
            .iter()
            .filter(|(_, root)| *root == root_of(subject) || rng.gen_ratio(1, 15))
            .map(|(agent, _)| *agent)
            .collect();
        let codes = match rng.gen_range(0..12) {
            0 => vec![],
            1 => vec!["work.read"],
            2 => vec!["work.do", "new.one"],
            3 | 4 => vec!["work.finish"],
            5 => vec!["work.do", "work.sign"],
            _ => vec!["work.do"],
        };
        Command::Issue(Request {
            id: 1_000 + u32::try_from(known.len()).expect("a short history"),
            subject,
            person: one(rng, &PEOPLE),
            agent: one(rng, &here),
            codes,
            until: self.hour + rng.gen_range(0..=12),
            fresh: rng.gen_ratio(2, 3),
        })
    }

    fn revoke(&self, rng: &mut StdRng) -> Option<Command> {
        let subject = rng.gen_range(0..SUBJECTS.len());
        let fates = self.log.fates(subject);
        let fate = if rng.gen_ratio(2, 3) {
            fates.last()
        } else {
            fates.choose(rng)
        }?;
        let wrong = rng.gen_ratio(1, 10);
        let by = if rng.gen_ratio(1, 4) {
            Claim::Person(fate.request.person)
        } else {
            self.who(rng, subject)
        };
        Some(Command::Revoke {
            subject,
            delegation: fate.request.id + u32::from(wrong),
            generation: fate.generation + i64::from(rng.gen_ratio(1, 10)),
            by,
        })
    }

    fn submit(&self, rng: &mut StdRng) -> Command {
        let known = self.submissions();
        if !known.is_empty() && rng.gen_ratio(1, 4) {
            let mut again = one(rng, &known);
            match rng.gen_range(0..8) {
                0 => again.who = self.who(rng, again.subject),
                1 => again.result = rng.gen_range(1..=3),
                2 => again.parent = again.parent.map(|(number, state)| (number + 1, state)),
                3 => again.subject = rng.gen_range(0..SUBJECTS.len()),
                _ => {}
            }
            return Command::Submit(again);
        }
        let subject = rng.gen_range(0..SUBJECTS.len());
        let chain = self.log.chain(subject);
        let states: Vec<(i64, u8)> = (1..).zip(chain.iter().map(|done| done.result)).collect();
        let last = states.last().copied();
        Command::Submit(Submission {
            subject,
            who: self.who(rng, subject),
            command: u8::try_from(known.len()).expect("a short history"),
            // There are only three states, so a subject often returns to one it has been in.
            parent: match rng.gen_range(0..12) {
                0 => None,
                1 => states.choose(rng).copied(),
                2 => last.map(|(number, _)| (number, 9)),
                _ => last,
            },
            result: rng.gen_range(1..=3),
        })
    }

    /// Something around the subjects. What was closed is more often opened than left.
    fn around(&self, rng: &mut StdRng) -> Command {
        let good = rng.gen_ratio(3, 5);
        let (person, organization) = (one(rng, &PEOPLE), rng.gen_range(1..=2));
        match rng.gen_range(0..6) {
            0 => Command::Agent {
                agent: one(rng, &AGENTS).0,
                works: good,
            },
            1 => Command::Place {
                place: one(rng, &PLACES).0,
                open: good,
            },
            2 => Command::Membership {
                person,
                organization,
                state: match (good, rng.gen_ratio(1, 2)) {
                    (true, _) => Member::Active,
                    (false, true) => Member::Suspended,
                    (false, false) => Member::Ended,
                },
            },
            3 => Command::Person {
                person,
                blocked: !good,
            },
            4 => Command::Role {
                holder: one(rng, &[31, 32, 33, SERVICE]),
                organization,
                given: good,
            },
            _ => Command::Wait,
        }
    }

    fn next(&self, rng: &mut StdRng) -> Command {
        let subject = rng.gen_range(0..SUBJECTS.len());
        match rng.gen_range(0..20) {
            0..=4 => self.issue(rng),
            5 | 6 => self.revoke(rng).unwrap_or(Command::Wait),
            7..=12 => self.submit(rng),
            13 | 14 => Command::Act {
                subject,
                who: self.who(rng, subject),
            },
            15 => Command::CatchUp {
                subject,
                who: self.who(rng, subject),
                applied: rng.gen_range(0..=self.log.chain(subject).len() + 1),
                limit: rng.gen_range(1..=3),
                spoil: match rng.gen_range(0..6) {
                    0 => Spoil::State,
                    1 => Spoil::FirstRow,
                    _ => Spoil::Nothing,
                },
            },
            _ => self.around(rng),
        }
    }
}

pub fn random_history(rng: &mut StdRng) -> Vec<Command> {
    let mut writer = Writer {
        log: Log::default(),
        history: vec![],
        hour: 0,
    };
    for _ in 0..STEPS {
        let command = writer.next(rng);
        writer.log.expect(&command);
        writer.hour += i64::from(command == Command::Wait);
        writer.history.push(command);
    }
    writer.history
}

pub fn name(command: &Command) -> &'static str {
    match command {
        Command::Issue(_) => "issue",
        Command::Revoke { .. } => "revoke",
        Command::Submit(_) => "submit",
        Command::Act { .. } => "act",
        Command::CatchUp { .. } => "catch up",
        _ => "around",
    }
}
