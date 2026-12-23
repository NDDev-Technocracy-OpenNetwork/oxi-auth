//! The truth, told again from the first event for every question.
//!
//! It keeps no dossiers, no numbers and no rows of consents: only what people did, in order. The
//! clock of a history never goes back, so the order is the time.

use super::commands::{Accept, Command, DOCUMENTS, PEOPLE, Rule, WAITS, Who, Whose};

#[derive(Debug, Clone)]
pub struct Edition {
    pub from: i64,
    pub again: bool,
    pub lasts_hours: Option<i64>,
    /// Text of every language, by the number that makes it different.
    pub texts: [Option<bool>; 3],
}

/// Somebody accepted.
#[derive(Debug, Clone, Copy)]
struct Yes {
    hour: i64,
    /// Whose record has it. An early one belongs to nobody until it is claimed.
    owner: Option<usize>,
    browser: Option<usize>,
    /// The hour it was claimed.
    claimed: Option<i64>,
    /// Place in the order of what reached the records.
    reached: usize,
    what: Accept,
}

/// Somebody took a consent back.
#[derive(Debug, Clone)]
struct No {
    hour: i64,
    reached: usize,
    request: u32,
    document: usize,
    who: Who,
    /// Records where something was taken back.
    heard: Vec<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct Log {
    pub hour: i64,
    pub editions: [Vec<Edition>; DOCUMENTS],
    yes: Vec<Yes>,
    no: Vec<No>,
    /// Joined pairs, the last one is undone first.
    pub joined: Vec<(usize, usize)>,
    /// First hour of every registration that has not been claimed.
    pub browsers: Vec<(usize, i64)>,
    order: usize,
}

impl Log {
    /// The person and everybody joined to them, through any number of joinings.
    pub fn one_with(&self, person: usize) -> Vec<usize> {
        let mut all = vec![person];
        loop {
            let more = self
                .joined
                .iter()
                .find(|(kept, joined)| all.contains(kept) && !all.contains(joined));
            match more {
                Some((_, joined)) => all.push(*joined),
                None => return all,
            }
        }
    }

    pub fn is_joined_away(&self, person: usize) -> bool {
        self.joined.iter().any(|(_, joined)| *joined == person)
    }

    /// The first edition whose acceptance still counts.
    pub fn floor(&self, document: usize) -> usize {
        let forced = |edition: &Edition| edition.again && edition.from <= self.hour;
        let editions = &self.editions[document];
        (0..editions.len())
            .filter(|n| forced(&editions[*n]))
            .max()
            .map_or(0, |n| n + 1)
    }

    pub fn shown(&self, document: usize) -> Option<usize> {
        let editions = &self.editions[document];
        (0..editions.len())
            .filter(|n| editions[*n].from <= self.hour)
            .max()
            .map(|n| n + 1)
    }

    /// Whether a withdrawal this record has heard undoes the acceptance, looking at one record only.
    fn undone_at_home(&self, yes: &Yes, owner: usize) -> bool {
        self.no.iter().any(|no| {
            let concerns = no.document == yes.what.document && no.heard.contains(&owner);
            let after = no.reached > yes.reached;
            concerns && (after || (yes.claimed.is_some() && no.hour >= yes.hour))
        })
    }

    /// The same for all records of the person together: whatever was said later counts.
    fn undone(&self, yes: &Yes, owner: usize, all: &[usize]) -> bool {
        let elsewhere = self.no.iter().any(|no| {
            no.document == yes.what.document
                && no.hour >= yes.hour
                && no.heard.iter().any(|r| *r != owner && all.contains(r))
        });
        elsewhere || self.undone_at_home(yes, owner)
    }

    fn why(&self, person: usize, document: usize, whose: Whose) -> &'static str {
        let all = self.one_with(person);
        let said: Vec<&Yes> = self
            .yes
            .iter()
            .filter(|yes| yes.what.document == document)
            .filter(|yes| yes.owner.is_some_and(|owner| all.contains(&owner)))
            .collect();
        if said.is_empty() {
            return "never";
        }
        let standing: Vec<&&Yes> = said
            .iter()
            .filter(|yes| !self.undone(yes, yes.owner.expect("an owner"), &all))
            .collect();
        if standing.is_empty() {
            return "withdrawn";
        }
        let fresh: Vec<&&&Yes> = standing
            .iter()
            .filter(|yes| yes.what.version >= self.floor(document))
            .collect();
        if fresh.is_empty() {
            return "new version";
        }
        let lasting: Vec<&&&&Yes> = fresh
            .iter()
            .filter(|yes| {
                let edition = &self.editions[document][yes.what.version - 1];
                let lasts = edition
                    .lasts_hours
                    .is_none_or(|hours| self.hour < yes.hour + hours);
                lasts && self.may_speak(yes.what.who)
            })
            .collect();
        if lasting.is_empty() {
            return "ended";
        }
        let counts = lasting.iter().any(|yes| match whose {
            Whose::Anyone => true,
            Whose::Person => yes.what.who == Who::Oneself,
            Whose::Representative => yes.what.who != Who::Oneself,
        });
        if counts { "holds" } else { "other speaker" }
    }

    fn may_speak(&self, who: Who) -> bool {
        match who {
            Who::Oneself => true,
            Who::For { until, .. } => self.hour < until,
        }
    }

    /// Whether the speaker may decide, or the word of the refusal.
    fn speaker(&self, person: usize, who: Who) -> Result<(), &'static str> {
        if let Who::For { parent, .. } = who
            && self.one_with(person).contains(&parent)
        {
            return Err("own representative");
        }
        if self.may_speak(who) {
            Ok(())
        } else {
            Err("representation ended")
        }
    }

    fn text(&self, what: &Accept) -> Result<(), &'static str> {
        let editions = &self.editions[what.document];
        let Some(edition) = what.version.checked_sub(1).and_then(|n| editions.get(n)) else {
            return Err("no such version");
        };
        if what.version < self.floor(what.document) {
            return Err("outdated");
        }
        edition.texts[what.language]
            .map(|_| ())
            .ok_or("no such text")
    }

    fn waiting(&self, browser: usize) -> bool {
        self.browsers
            .iter()
            .any(|(known, since)| *known == browser && self.hour < since + WAITS)
    }

    fn next(&mut self) -> usize {
        self.order += 1;
        self.order
    }

    /// Answer the command and remember it.
    pub fn expect(&mut self, command: &Command) -> String {
        match command {
            Command::Publish {
                document,
                again,
                delay,
                lasts_days,
                languages,
            } => {
                let from = self.hour + delay;
                let editions = &mut self.editions[*document];
                if *languages == 0 {
                    return "no texts".into();
                }
                if lasts_days.is_some_and(|days| days == 0) {
                    return "bad term".into();
                }
                match editions.last() {
                    None if !again => return "corrects nothing".into(),
                    Some(last) if from < last.from => return "before earlier".into(),
                    _ => {}
                }
                editions.push(Edition {
                    from,
                    again: *again,
                    lasts_hours: lasts_days.map(|days| i64::from(days) * 24),
                    texts: std::array::from_fn(|n| (n < *languages).then_some(false)),
                });
                "published".into()
            }
            Command::Translate {
                document,
                version,
                language,
                other,
            } => {
                let editions = &mut self.editions[*document];
                let Some(edition) = version.checked_sub(1).and_then(|n| editions.get_mut(n)) else {
                    return "no such version".into();
                };
                match edition.texts[*language] {
                    None => {
                        edition.texts[*language] = Some(*other);
                        "added".into()
                    }
                    Some(known) if known == *other => "repeated".into(),
                    Some(_) => "text taken".into(),
                }
            }
            Command::Accept { person, what } => self.accept(*person, *what).into(),
            Command::Withdraw {
                person,
                request,
                document,
                who,
                rule,
            } => self
                .withdraw(*person, *request, *document, *who, *rule)
                .into(),
            Command::AcceptEarly { browser, what } => self.accept_early(*browser, *what).into(),
            Command::Claim {
                person,
                browser,
                wrong_secret,
            } => {
                if *wrong_secret || !self.waiting(*browser) {
                    return "nothing pending".into();
                }
                let all = self.one_with(*person);
                let waiting: Vec<usize> = (0..self.yes.len())
                    .filter(|n| self.yes[*n].owner.is_none())
                    .filter(|n| self.yes[*n].browser == Some(*browser))
                    .collect();
                let mut moved = 0;
                for n in waiting {
                    if self.used_by(self.yes[n].what.request, &all) {
                        continue;
                    }
                    self.yes[n].owner = Some(*person);
                    self.yes[n].claimed = Some(self.hour);
                    self.yes[n].reached = self.next();
                    moved += 1;
                }
                self.browsers.retain(|(known, _)| known != browser);
                // Whatever was not moved is gone with the registration.
                self.yes
                    .retain(|yes| yes.owner.is_some() || yes.browser != Some(*browser));
                format!("claimed {moved}")
            }
            Command::Join { kept, joined } => {
                self.joined.push((*kept, *joined));
                "joined".into()
            }
            Command::Separate => {
                self.joined.pop();
                "separated".into()
            }
            Command::Due {
                person,
                whose,
                mandatory,
            } => {
                let mut told = [String::new(), String::new()];
                for document in 0..DOCUMENTS {
                    if self.editions[document].is_empty() {
                        return "not published".into();
                    }
                    let Some(shown) = self.shown(document) else {
                        continue;
                    };
                    let why = self.why(*person, document, *whose);
                    if why != "holds" {
                        let list = usize::from(!mandatory[document]);
                        told[list] += &format!(" {document}/{shown} {why};");
                    }
                }
                let [mandatory, optional] = told;
                format!("mandatory:{mandatory} optional:{optional}")
            }
            Command::Wait { hours } => {
                self.hour += hours;
                "later".into()
            }
        }
    }

    /// Whether one of these records has a word under this request.
    fn used_by(&self, request: u32, all: &[usize]) -> bool {
        let accepted = self.yes.iter().any(|yes| {
            yes.what.request == request && yes.owner.is_some_and(|owner| all.contains(&owner))
        });
        let refused = self
            .no
            .iter()
            .any(|no| no.request == request && no.heard.iter().any(|record| all.contains(record)));
        accepted || refused
    }

    fn accept(&mut self, person: usize, what: Accept) -> &'static str {
        let all = self.one_with(person);
        if self.used_by(what.request, &all) {
            let same = self
                .yes
                .iter()
                .any(|yes| yes.what == what && yes.owner.is_some_and(|owner| all.contains(&owner)));
            return if same { "repeated" } else { "request taken" };
        }
        if let Err(word) = self
            .speaker(person, what.who)
            .and_then(|()| self.text(&what))
        {
            return word;
        }
        // Said at the same moment under the other record, a withdrawal wins.
        let clash = self.no.iter().any(|no| {
            no.document == what.document
                && no.hour >= self.hour
                && no.heard.iter().any(|r| *r != person && all.contains(r))
        });
        if clash {
            return "clock behind";
        }
        let reached = self.next();
        self.yes.push(Yes {
            hour: self.hour,
            owner: Some(person),
            browser: None,
            claimed: None,
            reached,
            what,
        });
        "accepted"
    }

    fn withdraw(
        &mut self,
        person: usize,
        request: u32,
        document: usize,
        who: Who,
        rule: Rule,
    ) -> &'static str {
        let all = self.one_with(person);
        if self.used_by(request, &all) {
            let same = self.no.iter().any(|no| {
                no.request == request
                    && no.document == document
                    && no.who == who
                    && no.heard.iter().any(|record| all.contains(record))
            });
            return match (same, rule) {
                (false, _) => "request taken",
                (true, Rule::Mandatory) => "mandatory repeated",
                (true, _) => "optional repeated",
            };
        }
        if let Err(word) = self.speaker(person, who) {
            return word;
        }
        let heard: Vec<usize> = all
            .iter()
            .copied()
            .filter(|record| {
                self.yes.iter().any(|yes| {
                    yes.owner == Some(*record)
                        && yes.what.document == document
                        && !self.undone_at_home(yes, *record)
                })
            })
            .collect();
        if heard.is_empty() {
            return "nothing stands";
        }
        if rule == Rule::NotNow {
            return "not now";
        }
        let reached = self.next();
        self.no.push(No {
            hour: self.hour,
            reached,
            request,
            document,
            who,
            heard,
        });
        if rule == Rule::Mandatory {
            "mandatory"
        } else {
            "optional"
        }
    }

    fn accept_early(&mut self, browser: usize, what: Accept) -> &'static str {
        let known = self.browsers.iter().any(|(known, _)| *known == browser);
        if known && !self.waiting(browser) {
            return "nothing pending";
        }
        if what.who != Who::Oneself {
            return "representative without account";
        }
        let before = self
            .yes
            .iter()
            .filter(|yes| yes.owner.is_none() && yes.browser == Some(browser))
            .find(|yes| yes.what.request == what.request);
        if let Some(before) = before {
            return if before.what == what {
                "repeated"
            } else {
                "request taken"
            };
        }
        if let Err(word) = self.text(&what) {
            return word;
        }
        if !known {
            self.browsers.push((browser, self.hour));
        }
        self.yes.push(Yes {
            hour: self.hour,
            owner: None,
            browser: Some(browser),
            claimed: None,
            reached: 0,
            what,
        });
        "accepted"
    }

    /// How many words are in the records of this person.
    pub fn words_of(&self, person: usize) -> usize {
        let yes = self.yes.iter().filter(|yes| yes.owner == Some(person));
        let no = self.no.iter().filter(|no| no.heard.contains(&person));
        yes.count() + no.count()
    }

    pub fn holds(&self, person: usize, document: usize) -> bool {
        self.why(person, document, Whose::Anyone) == "holds"
    }

    pub fn people_apart(&self) -> Vec<usize> {
        (0..PEOPLE)
            .filter(|person| !self.is_joined_away(*person))
            .collect()
    }
}
