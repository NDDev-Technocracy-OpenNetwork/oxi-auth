//! Stands for the database: the tables of the module, and nothing kept beside them.

use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::consent::{
    Acceptance, Code, Consents, Demand, Document, DocumentKey, Dossier, DossierId, Entry, Language,
    Link, NewVersion, Pending, PendingAcceptance, PendingEntry, PendingKey, PendingSecret, Proof,
    PublishError, Published, Refusal, Speaker, Text, TextDigest, TextLink, Version, VersionLabel,
    Weight, WhoseWord, Why, Withdrawal, WithdrawalRequest, WithdrawalRule,
};
use uuid::Uuid;

use super::commands::{Accept, Command, DOCUMENTS, LANGUAGES, Rule, WAITS, Who, Whose};

pub fn at(hour: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_800_000_000, 0).unwrap() + Duration::hours(hour)
}

pub fn code(text: &str) -> Code {
    Code::new(text).unwrap()
}

pub fn text_of(document: usize, version: usize, language: usize, other: bool) -> String {
    format!(
        "document {document}, version {version}, {}, {other}",
        LANGUAGES[language]
    )
}

pub fn text(document: usize, version: usize, language: usize, other: bool) -> Text {
    Text {
        language: Language::new(LANGUAGES[language]).unwrap(),
        digest: TextDigest::of(text_of(document, version, language, other).as_bytes()),
        link: TextLink::new(format!(
            "https://example.org/{document}/{version}/{language}/{other}"
        ))
        .unwrap(),
    }
}

pub fn key(document: usize) -> DocumentKey {
    DocumentKey {
        organization: None,
        code: code(["privacy_policy", "advertising"][document]),
    }
}

fn request(number: u32) -> Uuid {
    Uuid::from_u128(0x7000_0000 + u128::from(number))
}

/// Tables. A consent row and a link have nothing in common but the dossier.
pub struct Store {
    pub hour: i64,
    /// Numbers of the people: the only thing that differs between two runs of [`Store::with`].
    people: Vec<Uuid>,
    versions: Vec<(usize, Version)>,
    pub links: Vec<Link>,
    pub entries: Vec<Entry>,
    pub pending: Vec<(PendingKey, DateTime<Utc>, Vec<PendingEntry>)>,
    merges: Vec<(usize, usize)>,
    secrets: Vec<PendingSecret>,
}

impl Store {
    pub fn with(people: Vec<Uuid>) -> Self {
        // Fixed numbers: a repeated history leaves the same rows.
        let secret = |n: u8| {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            PendingSecret::parse(&URL_SAFE_NO_PAD.encode([n; 32])).unwrap()
        };
        Self {
            hour: 0,
            people,
            versions: vec![],
            links: vec![],
            entries: vec![],
            pending: vec![],
            merges: vec![],
            secrets: (0..=u8::MAX).map(secret).collect(),
        }
    }

    pub fn document(&self, document: usize) -> Document {
        let versions = self.versions.iter().filter(|(of, _)| *of == document);
        let versions = versions.map(|(_, version)| version.clone()).collect();
        Document::load(key(document), versions).expect("stored versions are whole")
    }

    /// Link of the person, made at the first need.
    fn dossier_id(&mut self, person: usize) -> DossierId {
        let number = self.people[person];
        if let Some(link) = self.links.iter().find(|link| link.person == number) {
            return link.dossier;
        }
        let dossier = DossierId::from_uuid(Uuid::from_u128(0xd055 + person as u128));
        self.links.push(Link {
            person: number,
            dossier,
        });
        dossier
    }

    fn dossier(&mut self, person: usize) -> Dossier {
        let id = self.dossier_id(person);
        let rows = self.entries.iter().filter(|entry| entry.dossier == id);
        Dossier::load(id, rows.cloned().collect()).expect("no row is missing")
    }

    pub fn one_with(&self, person: usize) -> Vec<usize> {
        let mut all = vec![person];
        let mut next = 0;
        while next < all.len() {
            let to = all[next];
            all.extend(
                self.merges
                    .iter()
                    .filter(|(kept, _)| *kept == to)
                    .map(|(_, j)| *j),
            );
            next += 1;
        }
        all
    }

    pub fn consents(&mut self, person: usize) -> Consents {
        let mut all = self.one_with(person).into_iter();
        let own = all.next().expect("the person");
        let own = self.dossier(own);
        let joined = all.map(|other| self.dossier(other)).collect();
        Consents::new(own, joined)
    }

    fn speaker(&mut self, who: Who) -> Speaker {
        match who {
            Who::Oneself => Speaker::Person,
            Who::For { parent, until } => Speaker::Representative {
                dossier: self.dossier_id(parent),
                basis: code("parent"),
                until: at(until),
            },
        }
    }

    fn acceptance(&mut self, what: &Accept) -> Acceptance {
        Acceptance {
            request: request(what.request),
            version: what.version as i64,
            language: Language::new(LANGUAGES[what.language]).unwrap(),
            method: code("checkbox_web"),
            speaker: self.speaker(what.who),
        }
    }

    pub fn carry_out(&mut self, command: &Command) -> String {
        let now = at(self.hour);
        match command {
            Command::Publish {
                document,
                again,
                delay,
                lasts_days,
                languages,
            } => {
                let known = self.document(*document);
                let number = known.versions().len() + 1;
                let new = NewVersion {
                    label: VersionLabel::new(number.to_string()).unwrap(),
                    in_force_from: now + Duration::hours(*delay),
                    accept_again: *again,
                    lasts_days: *lasts_days,
                    texts: (0..*languages)
                        .map(|language| text(*document, number, language, false))
                        .collect(),
                };
                match known.publish(new.clone()) {
                    Ok(Published::New(version)) => {
                        self.versions.push((*document, version));
                        let again = self.document(*document).publish(new);
                        assert!(matches!(again, Ok(Published::Repeated(_))), "{again:?}");
                        "published".into()
                    }
                    Ok(Published::Repeated(_)) => "repeated".into(),
                    Err(error) => publish_word(&error).into(),
                }
            }
            Command::Translate {
                document,
                version,
                language,
                other,
            } => {
                let label = VersionLabel::new(version.to_string()).unwrap();
                let new = text(*document, *version, *language, *other);
                match self.document(*document).add_text(&label, new) {
                    Ok(Published::New((number, text))) => {
                        let mut versions = self.versions.iter_mut();
                        let (_, row) = versions
                            .find(|(of, version)| of == document && version.number == number)
                            .expect("the version");
                        row.texts.push(text);
                        "added".into()
                    }
                    Ok(Published::Repeated(_)) => "repeated".into(),
                    Err(error) => publish_word(&error).into(),
                }
            }
            Command::Accept { person, what } => {
                let document = self.document(what.document);
                let asked = self.acceptance(what);
                match self.consents(*person).accept(&document, &asked, now) {
                    Ok(rows) => {
                        let proof = Proof::of(&rows.entries[0], &document).expect("a proof");
                        let shown = [false, true].map(|other| {
                            text_of(what.document, what.version, what.language, other)
                        });
                        assert!(shown.iter().any(|text| proof.is_of(text.as_bytes())));
                        self.write(rows.entries, rows.repeated);
                        if rows.repeated {
                            "repeated"
                        } else {
                            "accepted"
                        }
                        .into()
                    }
                    Err(refusal) => word(&refusal).into(),
                }
            }
            Command::Withdraw {
                person,
                request: number,
                document,
                who,
                rule,
            } => {
                let asked = WithdrawalRequest {
                    request: request(*number),
                    method: code("button_app"),
                    speaker: self.speaker(*who),
                };
                let rule = match rule {
                    Rule::Optional => WithdrawalRule::Optional,
                    Rule::Mandatory => WithdrawalRule::Mandatory,
                    Rule::NotNow => WithdrawalRule::NotNow(code("unpaid_loans")),
                };
                let (name, rows) =
                    match self
                        .consents(*person)
                        .withdraw(&key(*document), &asked, &rule, now)
                    {
                        Ok(Withdrawal::NothingStands) => return "nothing stands".into(),
                        Ok(Withdrawal::Optional(rows)) => ("optional", rows),
                        Ok(Withdrawal::Mandatory(rows)) => ("mandatory", rows),
                        Err(refusal) => return word(&refusal).into(),
                    };
                self.write(rows.entries, rows.repeated);
                if rows.repeated {
                    format!("{name} repeated")
                } else {
                    name.into()
                }
            }
            Command::AcceptEarly { browser, what } => self.accept_early(*browser, what),
            Command::Claim {
                person,
                browser,
                wrong_secret,
            } => {
                let mine = self.secrets[*browser].key();
                let Some(place) = self.pending.iter().position(|(key, ..)| *key == mine) else {
                    return "nothing pending".into();
                };
                let (key, expires_at, entries) = self.pending[place].clone();
                let pending = Pending {
                    key,
                    expires_at,
                    entries,
                };
                let consents = self.consents(*person);
                let secret = &self.secrets[if *wrong_secret { 255 } else { *browser }];
                match consents.claim(&pending, secret, Uuid::nil(), now) {
                    Ok(entries) => {
                        let moved = entries.len();
                        self.write(entries, false);
                        self.pending.remove(place);
                        format!("claimed {moved}")
                    }
                    Err(refusal) => word(&refusal).into(),
                }
            }
            Command::Join { kept, joined } => {
                self.merges.push((*kept, *joined));
                "joined".into()
            }
            Command::Separate => {
                self.merges.pop();
                "separated".into()
            }
            Command::Due {
                person,
                whose,
                mandatory,
            } => self.due(*person, *whose, *mandatory),
            Command::Wait { hours } => {
                self.hour += hours;
                "later".into()
            }
        }
    }

    fn accept_early(&mut self, browser: usize, what: &Accept) -> String {
        let now = at(self.hour);
        let document = self.document(what.document);
        let asked = self.acceptance(what);
        let secret = &self.secrets[browser];
        let mine = secret.key();
        let known = self.pending.iter().position(|(key, ..)| *key == mine);
        let pending = match known {
            Some(place) => {
                let (key, expires_at, entries) = self.pending[place].clone();
                Pending {
                    key,
                    expires_at,
                    entries,
                }
            }
            None => Pending::begin(mine, now, Duration::hours(WAITS)).expect("a good term"),
        };
        match pending.accept(secret, &document, &asked, now) {
            Ok(PendingAcceptance::New(entry)) => {
                match known {
                    Some(place) => self.pending[place].2.push(entry),
                    None => self
                        .pending
                        .push((pending.key, pending.expires_at, vec![entry])),
                }
                "accepted".into()
            }
            Ok(PendingAcceptance::Repeated(_)) => "repeated".into(),
            Err(refusal) => word(&refusal).into(),
        }
    }

    fn due(&mut self, person: usize, whose: Whose, mandatory: [bool; DOCUMENTS]) -> String {
        let now = at(self.hour);
        let whose = match whose {
            Whose::Person => WhoseWord::Person,
            Whose::Representative => WhoseWord::Representative,
            Whose::Anyone => WhoseWord::Anyone,
        };
        let documents: Vec<Document> = (0..DOCUMENTS).map(|n| self.document(n)).collect();
        let demands: Vec<Demand> = (0..DOCUMENTS)
            .map(|n| Demand {
                document: key(n),
                weight: if mandatory[n] {
                    Weight::Mandatory
                } else {
                    Weight::Optional
                },
                whose,
            })
            .collect();
        let consents = self.consents(person);
        let Ok(due) = consents.due(&demands, &documents, now) else {
            return "not published".into();
        };
        assert_eq!(due.lets_in(), due.mandatory.is_empty());
        let [mandatory, optional] = [&due.mandatory, &due.optional].map(|asks| {
            let told = asks.iter().map(|ask| {
                let n = (0..DOCUMENTS)
                    .find(|n| key(*n) == *ask.document)
                    .expect("known");
                let why = match ask.why {
                    Why::NeverAccepted => "never",
                    Why::Withdrawn => "withdrawn",
                    Why::NewVersion => "new version",
                    Why::Ended => "ended",
                    Why::OtherSpeaker => "other speaker",
                };
                assert!(consents.acceptance(&documents[n], whose, now).is_none());
                format!(" {n}/{} {why};", ask.version.number)
            });
            told.collect::<String>()
        });
        format!("mandatory:{mandatory} optional:{optional}")
    }

    /// The unique keys of the table: a number and a request are used once in a dossier.
    fn write(&mut self, entries: Vec<Entry>, repeated: bool) {
        if repeated {
            assert!(entries.iter().all(|entry| self.entries.contains(entry)));
            return;
        }
        for entry in entries {
            let clash = self.entries.iter().any(|row| {
                row.dossier == entry.dossier
                    && (row.number == entry.number || row.request == entry.request)
            });
            assert!(!clash, "{entry:?} is already there");
            self.entries.push(entry);
        }
    }

    pub fn words_of(&self, person: usize) -> usize {
        let number = self.people[person];
        let link = self.links.iter().find(|link| link.person == number);
        link.map_or(0, |link| {
            self.entries
                .iter()
                .filter(|e| e.dossier == link.dossier)
                .count()
        })
    }

    pub fn number_of(&self, person: usize) -> Uuid {
        self.people[person]
    }
}

fn publish_word(error: &PublishError) -> &'static str {
    match error {
        PublishError::LabelTaken(_) => "label taken",
        PublishError::Texts => "no texts",
        PublishError::BeforeEarlierVersion => "before earlier",
        PublishError::FirstVersionCorrectsNothing => "corrects nothing",
        PublishError::Term => "bad term",
        PublishError::NoSuchVersion(_) => "no such version",
        PublishError::TextTaken(_) => "text taken",
        PublishError::BrokenDocument => "broken",
    }
}

pub fn word(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::NoSuchVersion => "no such version",
        Refusal::NoSuchText => "no such text",
        Refusal::OutdatedVersion { .. } => "outdated",
        Refusal::RequestTaken => "request taken",
        Refusal::RepresentationEnded => "representation ended",
        Refusal::OwnRepresentative => "own representative",
        Refusal::RepresentativeWithoutAccount => "representative without account",
        Refusal::WithdrawalNotNow { .. } => "not now",
        Refusal::NothingPending => "nothing pending",
        Refusal::PendingTerm => "pending term",
        Refusal::TooManyPending => "too many pending",
        Refusal::ClockBehind { .. } => "clock behind",
    }
}
