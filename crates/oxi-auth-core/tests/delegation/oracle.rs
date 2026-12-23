//! The definition of the rules over the bare list of what has happened.
//!
//! It keeps no generation, no active delegation and no last state: each is found by reading the
//! list again from the start.

use super::commands::{
    AGENTS, Claim, Command, Id, Member, Request, SERVICE, SUBJECTS, Spoil, Submission, path_of,
    root_of,
};

#[derive(Debug, Clone, Default)]
pub struct Log {
    hour: i64,
    happened: Vec<Command>,
}

/// What became of one delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fate {
    pub request: Request,
    pub generation: i64,
    pub ended: Option<&'static str>,
    /// The last accepted state when it was issued.
    pub starts_from: Option<(i64, u8)>,
}

impl Log {
    /// Says what must come out of the command, and remembers it if it changed something.
    pub fn expect(&mut self, command: &Command) -> &'static str {
        let word = match command {
            Command::Issue(request) => self.issue(request),
            Command::Revoke {
                subject,
                delegation,
                generation,
                by,
            } => self.revoke(*subject, *delegation, *generation, *by),
            Command::Submit(submission) => self.submit(submission),
            Command::Act { subject, who } => {
                let refused = self.refused(*who, *subject, "work.do");
                refused.unwrap_or("may act")
            }
            Command::CatchUp {
                subject,
                who,
                applied,
                limit,
                spoil,
            } => self.catch_up(*subject, *who, (*applied, *limit), *spoil),
            _ => "done",
        };
        if matches!(command, Command::Wait) {
            self.hour += 1;
        }
        if matches!(word, "issued" | "revoked" | "accepted" | "done") {
            self.happened.push(command.clone());
        }
        word
    }

    /// The last thing said about a matter; everything is fine until something was said.
    fn last(&self, about: impl Fn(&Command) -> Option<bool>) -> bool {
        self.happened.iter().rev().find_map(about).unwrap_or(true)
    }

    fn may(&self, holder: Id, subject: usize) -> bool {
        let root = root_of(subject);
        let open = path_of(SUBJECTS[subject].0).iter().all(|above| {
            self.last(|command| match command {
                Command::Place { place, open } if place == above => Some(*open),
                _ => None,
            })
        });
        let member = self.last(|command| match command {
            Command::Membership {
                person,
                organization,
                state,
            } if (*person, *organization) == (holder, root) => Some(*state == Member::Active),
            _ => None,
        });
        let free = self.last(|command| match command {
            Command::Person { person, blocked } if *person == holder => Some(!blocked),
            _ => None,
        });
        let role = self.last(|command| match command {
            Command::Role {
                holder: who,
                organization,
                given,
            } if (*who, *organization) == (holder, root) => Some(*given),
            _ => None,
        });
        open && member && free && role
    }

    /// Delegations of the subject from the first to the last.
    pub fn fates(&self, subject: usize) -> Vec<Fate> {
        let mut fates: Vec<Fate> = vec![];
        let mut last = None;
        for command in &self.happened {
            match command {
                Command::Issue(request) if request.subject == subject => {
                    end(&mut fates, "replaced");
                    fates.push(Fate {
                        request: request.clone(),
                        generation: fates.len() as i64 + 1,
                        ended: None,
                        starts_from: last,
                    });
                }
                Command::Revoke { subject: of, .. } if *of == subject => {
                    end(&mut fates, "revoked");
                }
                Command::Submit(done) if done.subject == subject => {
                    last = Some((last.map_or(1, |(number, _)| number + 1), done.result));
                }
                _ => {
                    let working = fates.last().map(|fate| fate.request.clone());
                    let reason = working.and_then(|request| ends(command, &request));
                    if let Some(reason) = reason {
                        end(&mut fates, reason);
                    }
                }
            }
        }
        fates
    }

    pub fn chain(&self, subject: usize) -> Vec<Submission> {
        let done = self.happened.iter().filter_map(|command| match command {
            Command::Submit(done) if done.subject == subject => Some(*done),
            _ => None,
        });
        done.collect()
    }

    fn head(&self, subject: usize) -> Option<(i64, u8)> {
        let chain = self.chain(subject);
        chain.last().map(|last| (chain.len() as i64, last.result))
    }

    /// Why they may not do it now, if they may not.
    fn refused(&self, who: Claim, subject: usize, code: &str) -> Option<&'static str> {
        let holder = match who {
            Claim::Operator | Claim::System => return None,
            Claim::Person(person) => person,
            Claim::Service => SERVICE,
            Claim::Agent {
                agent,
                delegation,
                generation,
            } => {
                let fates = self.fates(subject);
                let own = fates.iter().find(|fate| {
                    fate.request.id == delegation
                        && fate.generation == generation
                        && fate.ended.is_none()
                });
                let Some(own) = own else {
                    return Some("delegation_ended");
                };
                if own.request.agent != agent {
                    return Some("other_agent");
                }
                if own.request.until <= self.hour {
                    return Some("delegation_expired");
                }
                let codes = &own.request.codes;
                let whole = codes.contains(&"work.finish") && code == "work.do";
                if !codes.contains(&code) && !whole {
                    return Some("access_denied");
                }
                own.request.person
            }
        };
        (!self.may(holder, subject)).then_some("access_denied")
    }

    fn issue(&self, request: &Request) -> &'static str {
        let known = self.happened.iter().find_map(|command| match command {
            Command::Issue(known) if known.id == request.id => Some(known),
            _ => None,
        });
        // How fresh the confirmation was is not a part of the request itself.
        let same = known.is_some_and(|known| {
            *request
                == Request {
                    fresh: request.fresh,
                    ..known.clone()
                }
        });
        let works = self.last(|command| match command {
            Command::Agent { agent, works } if *agent == request.agent => Some(*works),
            _ => None,
        });
        let here = AGENTS.contains(&(request.agent, root_of(request.subject)));
        let signs = |code: &&str| ["work.sign", "work.finish"].contains(code);
        if same {
            "issue repeated"
        } else if !self.may(request.person, request.subject) {
            "access_denied"
        } else if known.is_some() {
            "delegation_id_taken"
        } else if !works || !here {
            "agent_unavailable"
        } else if request.codes.is_empty() {
            "nothing_delegated"
        } else if request.codes.contains(&"new.one") {
            "unknown_permissions"
        } else if !request.fresh && request.codes.iter().any(signs) {
            "confirmation_required"
        } else if request.until <= self.hour {
            "term_in_past"
        } else {
            "issued"
        }
    }

    fn revoke(&self, subject: usize, id: Id, generation: i64, by: Claim) -> &'static str {
        let fates = self.fates(subject);
        let target = fates
            .iter()
            .find(|fate| fate.request.id == id && fate.generation == generation);
        let allowed = match by {
            Claim::Person(person) if target.is_some_and(|fate| fate.request.person == person) => {
                Ok(())
            }
            Claim::Agent {
                agent, delegation, ..
            } => {
                if target.is_some_and(|fate| {
                    (fate.request.agent, fate.request.id) == (agent, delegation)
                }) {
                    Ok(())
                } else {
                    Err("not_for_agents")
                }
            }
            _ => match self.refused(by, subject, "work.revoke") {
                None => Ok(()),
                Some(reason) => Err(reason),
            },
        };
        if let Err(reason) = allowed {
            return reason;
        }
        let Some(target) = target else {
            return "delegation_not_found";
        };
        if target.ended.is_some() {
            "already ended"
        } else {
            "revoked"
        }
    }

    fn submit(&self, submission: &Submission) -> &'static str {
        let chain = self.chain(submission.subject);
        let known = chain.iter().find(|done| done.command == submission.command);
        if known == Some(submission) {
            return "result repeated";
        }
        let refused = self.refused(submission.who, submission.subject, "work.do");
        if let Some(refused) = refused {
            refused
        } else if known.is_some() {
            "command_taken"
        } else if submission.parent != self.head(submission.subject) {
            "stale_parent"
        } else {
            "accepted"
        }
    }

    fn catch_up(
        &self,
        subject: usize,
        who: Claim,
        (applied, limit): (usize, usize),
        spoil: Spoil,
    ) -> &'static str {
        if matches!(who, Claim::Agent { .. }) {
            return "not_for_agents";
        }
        if let Some(refused) = self.refused(who, subject, "work.read") {
            return refused;
        }
        let there = self.chain(subject).len();
        let wrong_state = applied > there || (spoil == Spoil::State && applied > 0);
        let lost_row = spoil == Spoil::FirstRow && applied < there;
        if wrong_state || lost_row {
            "chain_differs"
        } else if applied + limit >= there {
            "caught up"
        } else {
            "more to read"
        }
    }

    pub fn agents_disabled(&self) -> usize {
        let mut works = [true; AGENTS.len()];
        let mut times = 0;
        for command in &self.happened {
            if let Command::Agent { agent, works: now } = command {
                let at = AGENTS
                    .iter()
                    .position(|(id, _)| id == agent)
                    .expect("an agent");
                times += usize::from(works[at] && !now);
                works[at] = *now;
            }
        }
        times
    }
}

fn end(fates: &mut [Fate], reason: &'static str) {
    if let Some(last) = fates.last_mut() {
        last.ended = last.ended.or(Some(reason));
    }
}

/// What happened around the subject ends such a delegation.
fn ends(command: &Command, request: &Request) -> Option<&'static str> {
    match command {
        Command::Agent {
            agent,
            works: false,
        } if *agent == request.agent => Some("agent_disabled"),
        Command::Place { place, open: false }
            if path_of(SUBJECTS[request.subject].0).contains(place) =>
        {
            Some("place_suspended")
        }
        Command::Person {
            person,
            blocked: true,
        } if *person == request.person => Some("person_blocked"),
        Command::Membership {
            person,
            organization,
            state,
        } if (*person, *organization) == (request.person, root_of(request.subject)) => {
            match state {
                Member::Active => None,
                Member::Suspended => Some("membership_suspended"),
                Member::Ended => Some("membership_ended"),
            }
        }
        _ => None,
    }
}
