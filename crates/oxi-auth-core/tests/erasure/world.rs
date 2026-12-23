//! A small world around the decision: a database that is copied and restored, stores outside it,
//! a journal, and servers that stop at any moment.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::erasure::{
    BaseMark, Code, DynErasureStep, Erasure, ErasureJournal, ErasureStep, JournalCheck,
    JournalEntry, JournalError, JournalLine, JournalPage, KnownStep, NotReady, Readiness, Receipt,
    Recovery, ReplayStop, Stage, StepAnswer, StepBook, StepFailure, StepOrder, StepOwner,
    readiness,
};
use oxi_auth_core::merge::MergeLink;
use uuid::Uuid;

use super::support::{at, code, id};

pub type Who = u32;
pub const PEOPLE: [Who; 5] = [1, 2, 3, 4, 5];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active,
    Leaving,
    Merged,
    Erased,
}

/// An address of one person, lying with that person or with whoever they were joined into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub of: Who,
    pub with: Who,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merge {
    pub link: MergeLink,
    pub kept: Who,
    pub gone: Who,
    /// Whose addresses went over.
    pub moved: Vec<Who>,
}

/// Everything that a copy remembers and a restore brings back.
#[derive(Debug, Clone, PartialEq)]
pub struct Db {
    pub mark: u32,
    pub written_at: DateTime<Utc>,
    pub status: BTreeMap<Who, Status>,
    pub addresses: Vec<Address>,
    /// Tables of the project, one of them made by the new version.
    pub notes: BTreeSet<Who>,
    pub loyalty: BTreeSet<Who>,
    pub merges: Vec<Merge>,
    pub next_merge: u64,
    pub erasures: BTreeMap<Uuid, Erasure>,
    pub books: BTreeMap<Uuid, StepBook>,
    pub known: Vec<KnownStep>,
    pub recovery: Option<Recovery>,
    pub stop: Option<ReplayStop>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Journal {
    Answers,
    Down,
    /// Takes the line, but the answer gets lost.
    LosesAnswers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Works {
    Yes,
    Fails,
    HeldByLaw,
}

pub struct State {
    pub db: Db,
    pub base: u32,
    pub hour: i64,
    pub search: BTreeSet<Who>,
    pub acme_erp: BTreeSet<Who>,
    pub acme_erp_confirms: bool,
    pub lines: Vec<String>,
    pub journal: Journal,
    pub works: BTreeMap<&'static str, Works>,
}

impl State {
    fn new() -> Self {
        let all: BTreeSet<Who> = PEOPLE.into();
        Self {
            db: Db {
                mark: 0,
                written_at: at(0),
                status: PEOPLE.iter().map(|who| (*who, Status::Active)).collect(),
                addresses: PEOPLE
                    .iter()
                    .map(|who| Address {
                        of: *who,
                        with: *who,
                    })
                    .collect(),
                notes: all.clone(),
                loyalty: BTreeSet::new(),
                merges: vec![],
                next_merge: 1,
                erasures: BTreeMap::new(),
                books: BTreeMap::new(),
                known: OLD.iter().map(Part::known).collect(),
                recovery: None,
                stop: None,
            },
            base: 0,
            hour: 0,
            search: all.clone(),
            acme_erp: all,
            acme_erp_confirms: false,
            lines: vec![],
            journal: Journal::Answers,
            works: BTreeMap::new(),
        }
    }

    pub fn now(&self) -> DateTime<Utc> {
        at(self.hour)
    }

    pub fn readiness(&self) -> Readiness {
        let base = if self.db.mark == self.base {
            BaseMark::Same
        } else {
            BaseMark::Changed
        };
        let unknown = self.lines.iter().filter(|line| {
            let erasure = JournalLine::from_json(line).expect("a line").erasure();
            let known = self.db.erasures.get(&erasure);
            known.is_none_or(|known| matches!(known.stage, Stage::Waiting { .. }))
        });
        let journal = match (self.journal, unknown.count()) {
            (Journal::Down, _) => JournalCheck::Unreachable,
            (_, 0) => JournalCheck::Known,
            (_, count) => JournalCheck::UnknownLines(count),
        };
        readiness(
            base,
            self.db.recovery.as_ref(),
            self.db.stop.as_ref(),
            journal,
        )
    }

    pub fn serves(&self) -> bool {
        !matches!(self.readiness(), Readiness::NotReady(_))
    }

    pub fn needs_recovery(&self) -> bool {
        self.readiness() == Readiness::NotReady(NotReady::RecoveryNeeded)
    }

    /// The record that stays, and everybody joined into it, from the merges in force.
    pub fn joined(&self, who: Who) -> (Who, Vec<Who>) {
        let links = &self.db.merges;
        let mut kept = who;
        while let Some(link) = links.iter().find(|link| link.gone == kept) {
            kept = link.kept;
        }
        let mut below = vec![];
        let mut next = vec![kept];
        while let Some(owner) = next.pop() {
            let direct = links
                .iter()
                .filter(|link| link.kept == owner)
                .map(|link| link.gone);
            let direct: Vec<Who> = direct.collect();
            below.extend(&direct);
            next.extend(direct);
        }
        (kept, below)
    }

    pub fn works(&self, step: &str) -> Works {
        self.works.get(step).copied().unwrap_or(Works::Yes)
    }
}

/// Undoes a merge: addresses go back to where they came from.
pub fn separate(db: &mut Db, merge: Uuid) {
    let Some(at) = db.merges.iter().position(|known| known.link.merge == merge) else {
        return;
    };
    let merge = db.merges.remove(at);
    // The merging refuses any other order.
    let pair = [merge.kept, merge.gone];
    let touches = |later: &Merge| pair.contains(&later.kept) || pair.contains(&later.gone);
    let later = db
        .merges
        .iter()
        .find(|later| later.link.number > merge.link.number && touches(later));
    assert_eq!(
        later, None,
        "undone before a later merge of the same people"
    );
    for address in &mut db.addresses {
        if address.with == merge.kept && merge.moved.contains(&address.of) {
            address.with = merge.gone;
        }
    }
    if db.status[&merge.gone] == Status::Merged {
        db.status.insert(merge.gone, Status::Active);
    }
}

pub type Shared = Arc<Mutex<State>>;

pub fn look(shared: &Shared) -> MutexGuard<'_, State> {
    shared.lock().expect("no panic while locked")
}

pub fn shared() -> Shared {
    Arc::new(Mutex::new(State::new()))
}

/// The journal of the world.
#[derive(Clone)]
pub struct Paper(pub Shared);

fn silent() -> JournalError {
    JournalError {
        code: code("no_answer"),
    }
}

impl ErasureJournal for Paper {
    async fn append(&self, line: &JournalLine) -> Result<Receipt, JournalError> {
        let mut state = look(&self.0);
        if state.journal == Journal::Down {
            return Err(silent());
        }
        let text = line.to_json().expect("a line");
        if !state.lines.contains(&text) {
            state.lines.push(text);
        }
        if state.journal == Journal::LosesAnswers {
            return Err(silent());
        }
        Ok(Receipt {
            erasure: line.erasure(),
            line: line.digest().expect("a digest"),
            stored_at: state.now(),
        })
    }

    /// Two lines on a page.
    async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        let state = look(&self.0);
        if state.journal == Journal::Down {
            return Err(silent());
        }
        let from: usize = cursor.map_or(0, |text| text.parse().expect("our cursor"));
        let read = |text: &String| JournalLine::from_json(text).expect("a line");
        let page = state.lines.iter().skip(from).take(2);
        Ok(JournalPage {
            entries: page.map(|text| JournalEntry::Line(read(text))).collect(),
            next: (from + 2 < state.lines.len()).then(|| (from + 2).to_string()),
            complete_since: None,
        })
    }
}

pub struct Part {
    pub name: &'static str,
    owner: StepOwner,
}

pub const OLD: [Part; 4] = [
    Part {
        name: "notes",
        owner: StepOwner::Project,
    },
    Part {
        name: "search",
        owner: StepOwner::Project,
    },
    Part {
        name: "acme_erp",
        owner: StepOwner::Project,
    },
    Part {
        name: "contacts",
        owner: StepOwner::Module,
    },
];
/// The new version keeps something more about people.
pub const NEW: Part = Part {
    name: "loyalty",
    owner: StepOwner::Project,
};

impl Part {
    pub fn known(&self) -> KnownStep {
        KnownStep {
            name: code(self.name),
            owner: self.owner,
            retired: false,
        }
    }
}

/// A step of the world.
pub struct Cleaner(pub Shared, pub Part);

impl ErasureStep for Cleaner {
    fn name(&self) -> Code {
        code(self.1.name)
    }

    fn owner(&self) -> StepOwner {
        self.1.owner
    }

    async fn erase(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        let mut state = look(&self.0);
        let people: BTreeSet<Who> = PEOPLE
            .into_iter()
            .filter(|who| order.people().contains(&id(*who)))
            .collect();
        match state.works(self.1.name) {
            Works::Yes => {}
            Works::Fails => {
                return Err(StepFailure {
                    reason: code("offline"),
                });
            }
            Works::HeldByLaw => {
                return Ok(StepAnswer::Held {
                    reason: code("unpaid_loans"),
                    review_at: state.now() + Duration::hours(5),
                });
            }
        }
        match self.1.name {
            "notes" => state.db.notes.retain(|who| !people.contains(who)),
            "loyalty" => state.db.loyalty.retain(|who| !people.contains(who)),
            "search" => state.search.retain(|who| !people.contains(who)),
            "contacts" => {
                // By the number of whoever holds the row: the module knows no other way.
                state.db.addresses.retain(|row| !people.contains(&row.with));
                for who in people {
                    state.db.status.insert(who, Status::Erased);
                }
            }
            _ => {
                if state.acme_erp_confirms {
                    state.acme_erp.retain(|who| !people.contains(who));
                }
                if people.iter().any(|who| state.acme_erp.contains(who)) {
                    return Ok(StepAnswer::Waiting {
                        ask_again_at: state.now() + Duration::hours(5),
                    });
                }
            }
        }
        Ok(StepAnswer::Done)
    }
}

pub fn cleaners(shared: &Shared, new: bool) -> Vec<Arc<DynErasureStep<'static>>> {
    let parts = OLD.into_iter().chain(new.then_some(NEW));
    parts
        .map(|part| Arc::from(DynErasureStep::new_box(Cleaner(Arc::clone(shared), part))))
        .collect()
}
