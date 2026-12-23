//! What happens in the world, and the storage around the decision: transactions and crashes.

use chrono::Duration;
use oxi_auth_core::erasure::{
    Ask, By, Effect, Eraser, Erasure, Grace, Hold, Recovery, RecoveryTask, SealWith, Stage,
    StepAnswer, StepFailure, StepOrder, replay,
};
use oxi_auth_core::rights::PersonStatus;
use uuid::Uuid;

use super::support::{code, id, now_or_never, numbers};
use super::world::{
    Db, Journal, Merge, NEW, Paper, Shared, State, Status, Who, Works, cleaners, look, separate,
    shared,
};
use oxi_auth_core::merge::MergeLink;

/// One thing that happens. Where it makes no sense, nothing happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Ask {
        who: Who,
        grace: i64,
    },
    ComeBack {
        who: Who,
    },
    EraseNow {
        who: Who,
    },
    PlaceHold {
        who: Who,
    },
    LiftHold {
        who: Who,
    },
    Merge {
        kept: Who,
        gone: Who,
    },
    Separate,
    Hours(i64),
    /// A server works until it is done or stops at the numbered moment.
    Work {
        new: bool,
        stops_at: Option<u32>,
    },
    /// A server that was thought dead brings an old answer.
    LateAnswer,
    Copy,
    Restore {
        copy: usize,
    },
    Recover {
        new: bool,
        stops_at: Option<u32>,
    },
    ConfirmHolds,
    Journal(Journal),
    Step(&'static str, Works),
    AcmeErpConfirms(bool),
    /// The new version starts next to the old one.
    Upgrade,
}

/// The server has stopped.
pub struct Stopped;

/// Counts down to the moment of the crash.
struct Fuse(Option<u32>);

impl Fuse {
    fn moment(&mut self) -> Result<(), Stopped> {
        match &mut self.0 {
            Some(0) => Err(Stopped),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

type Answer = Result<StepAnswer, StepFailure>;

pub struct World {
    pub shared: Shared,
    pub copies: Vec<Db>,
    pub upgraded: bool,
    late: Vec<(Uuid, StepOrder, Answer)>,
    next_erasure: u32,
    next_recovery: u32,
}

impl World {
    pub fn new() -> Self {
        Self {
            shared: shared(),
            copies: vec![],
            upgraded: false,
            late: vec![],
            next_erasure: 1000,
            next_recovery: 500,
        }
    }

    pub fn act(&mut self, action: Action) {
        let shared = self.shared.clone();
        let serves = look(&shared).serves();
        match action {
            Action::Hours(hours) => look(&shared).hour += hours,
            Action::Journal(journal) => look(&shared).journal = journal,
            Action::AcmeErpConfirms(yes) => look(&shared).acme_erp_confirms = yes,
            Action::Step(step, works) => {
                look(&shared).works.insert(step, works);
            }
            Action::Copy => self.copies.push(look(&shared).db.clone()),
            Action::Restore { copy } => {
                if let Some(copy) = self.copies.get(copy) {
                    let mut state = look(&shared);
                    state.db = copy.clone();
                    state.base += 1;
                    if self.upgraded {
                        introduce(&mut state.db, false);
                    }
                }
            }
            Action::Recover { new, stops_at } => {
                let _ = self.recover(new && self.upgraded, &mut Fuse(stops_at));
            }
            Action::LateAnswer => {
                if let Some((erasure, order, answer)) = self.late.pop() {
                    let mut state = look(&shared);
                    let now = state.now();
                    if let Some(book) = state.db.books.get_mut(&erasure) {
                        book.record(&order, answer, now);
                    }
                }
            }
            Action::ConfirmHolds => self.each(|erasure, _| {
                if let Stage::Waiting {
                    restart: Some(restart),
                    ..
                } = erasure.stage
                {
                    erasure
                        .confirm_holds(restart.recovery, By::Operator)
                        .expect("waits");
                }
            }),
            _ if !serves => {}
            Action::Upgrade => {
                if !self.upgraded {
                    self.upgraded = true;
                    introduce(&mut look(&shared).db, true);
                }
            }
            Action::Work { new, stops_at } => {
                let _ = self.work(new && self.upgraded, &mut Fuse(stops_at));
            }
            Action::Ask { who, grace } => self.ask(who, grace),
            Action::ComeBack { who } => self.of(who, |erasure, state| {
                if let Ok(effects) = erasure.give_back(state.now()) {
                    apply(&mut state.db, &effects);
                }
            }),
            Action::EraseNow { who } => self.of(who, |erasure, state| {
                let _ = erasure.erase_now(By::Themself { fresh: true }, state.now());
            }),
            Action::PlaceHold { who } => self.of(who, |erasure, state| {
                let hold = Hold {
                    id: id(1),
                    reason: code("court_case"),
                    review_at: state.now(),
                    placed_at: state.now(),
                };
                let _ = erasure.place_hold(hold, By::Operator);
            }),
            Action::LiftHold { who } => self.of(who, |erasure, _| {
                let _ = erasure.lift_hold(id(1), By::Operator);
            }),
            Action::Merge { kept, gone } => merge(&mut look(&shared).db, kept, gone),
            Action::Separate => {
                let mut state = look(&shared);
                let last = state.db.merges.last().cloned();
                if let Some(last) = last
                    && state.db.status[&state.joined(last.kept).0] == Status::Active
                {
                    separate(&mut state.db, last.link.merge);
                }
            }
        }
        let mut state = look(&shared);
        if !matches!(action, Action::Hours(_) | Action::Restore { .. }) {
            state.db.written_at = state.now();
        }
    }

    fn each(&self, mut change: impl FnMut(&mut Erasure, &mut State)) {
        let mut state = look(&self.shared);
        let ids: Vec<Uuid> = state.db.erasures.keys().copied().collect();
        for erasure in ids {
            let mut row = state.db.erasures[&erasure].clone();
            change(&mut row, &mut state);
            state.db.erasures.insert(erasure, row);
        }
    }

    fn of(&self, who: Who, mut change: impl FnMut(&mut Erasure, &mut State)) {
        self.each(|erasure, state| {
            if erasure.person == id(who) && matches!(erasure.stage, Stage::Waiting { .. }) {
                change(erasure, state);
            }
        });
    }

    fn ask(&mut self, who: Who, grace: i64) {
        let mut state = look(&self.shared);
        let status = match state.db.status[&who] {
            Status::Active => PersonStatus::Active,
            Status::Leaving => "leaving".into(),
            Status::Merged => PersonStatus::Merged,
            Status::Erased => PersonStatus::Erased,
        };
        let ask = Ask {
            id: id(self.next_erasure),
            person: id(who),
            status,
            by: By::Themself { fresh: true },
            grace: match grace {
                0 => Grace::None,
                hours => Grace::Lasts(Duration::hours(hours)),
            },
            due_by: None,
            last_owner_of: vec![],
        };
        if let Ok((erasure, effects)) = Erasure::request(ask, state.now()) {
            self.next_erasure += 1;
            apply(&mut state.db, &effects);
            state.db.erasures.insert(erasure.id, erasure);
        }
    }

    fn eraser(&self, new: bool) -> Eraser<Paper> {
        let journal = Paper(self.shared.clone());
        Eraser::new(journal, cleaners(&self.shared, new)).expect("a service")
    }

    fn work(&mut self, new: bool, fuse: &mut Fuse) -> Result<(), Stopped> {
        let eraser = self.eraser(new);
        let ids: Vec<Uuid> = look(&self.shared).db.erasures.keys().copied().collect();
        for erasure in ids {
            fuse.moment()?;
            {
                let mut state = look(&self.shared);
                let mut row = state.db.erasures[&erasure].clone();
                let who = number(row.person);
                let (kept, joined) = state.joined(who);
                let with = SealWith {
                    kept: id(kept),
                    project: [kept]
                        .iter()
                        .chain(&joined)
                        .map(|who| (id(*who), numbers(*who)))
                        .collect(),
                    joined: joined.into_iter().map(id).collect(),
                    people: code("reader"),
                };
                if row.seal(with, state.now()).is_ok() {
                    state.db.erasures.insert(erasure, row);
                }
            }
            fuse.moment()?;
            let stage = look(&self.shared).db.erasures[&erasure].stage.clone();
            if let Stage::Sending(line) = stage {
                let sent = now_or_never(eraser.send(&line));
                fuse.moment()?;
                if let Ok(line) = sent {
                    let mut state = look(&self.shared);
                    let book = oxi_auth_core::erasure::StepBook::new(&line);
                    let row = state.db.erasures.get_mut(&erasure).expect("known");
                    row.acknowledge(line).expect("was sent");
                    state.db.books.insert(erasure, book);
                }
            }
            self.run_steps(&eraser, erasure, fuse)?;
        }
        Ok(())
    }

    fn run_steps(
        &mut self,
        eraser: &Eraser<Paper>,
        erasure: Uuid,
        fuse: &mut Fuse,
    ) -> Result<(), Stopped> {
        let mine: Vec<_> = eraser.steps().into_iter().map(|step| step.name).collect();
        loop {
            fuse.moment()?;
            let order = {
                let mut state = look(&self.shared);
                let now = state.now();
                let known = state.db.known.clone();
                let Stage::Erasing(line) = state.db.erasures[&erasure].stage.clone() else {
                    return Ok(());
                };
                let book = state.db.books.get_mut(&erasure).expect("steps");
                let ready = book.ready_to_start(&known, &mine, now);
                let Some(step) = ready.first() else {
                    break;
                };
                book.start(step, &line, &known, Duration::hours(1), now)
                    .expect("ready")
            };
            fuse.moment()?;
            let answer = now_or_never(eraser.run(&order));
            if let Err(stopped) = fuse.moment() {
                self.late.push((erasure, order, answer));
                return Err(stopped);
            }
            let mut state = look(&self.shared);
            let now = state.now();
            let book = state.db.books.get_mut(&erasure).expect("steps");
            book.record(&order, answer, now);
        }
        let mut state = look(&self.shared);
        let now = state.now();
        let (book, known) = (state.db.books[&erasure].clone(), state.db.known.clone());
        let row = state.db.erasures.get_mut(&erasure).expect("known");
        let _ = row.finish(&book, &known, now);
        Ok(())
    }

    fn recover(&mut self, new: bool, fuse: &mut Fuse) -> Result<(), Stopped> {
        let eraser = self.eraser(new);
        {
            let mut state = look(&self.shared);
            if state.db.mark == state.base && !state.needs_recovery() && state.serves() {
                return Ok(());
            }
            let base = state.base;
            let open = state.db.recovery.as_ref().is_some_and(|recovery| {
                recovery.finished_at.is_none() && self.base_of(recovery.id) == base
            });
            if !open {
                self.next_recovery = 500 + base;
                let begun = Recovery::begin(id(500 + base), state.db.written_at, state.now());
                state.db.recovery = Some(begun);
            }
        }
        loop {
            fuse.moment()?;
            let recovery = look(&self.shared).db.recovery.clone().expect("begun");
            match recovery.next() {
                RecoveryTask::CloseAllAccess => {
                    self.set(|recovery| recovery.access_closed = true);
                }
                RecoveryTask::ReplaceSigningKeys => {
                    self.set(|recovery| recovery.signing_keys_replaced = true);
                }
                RecoveryTask::RestartWaiting => {
                    let ids: Vec<Uuid> = look(&self.shared).db.erasures.keys().copied().collect();
                    for erasure in ids {
                        fuse.moment()?;
                        let mut state = look(&self.shared);
                        let now = state.now();
                        let row = state.db.erasures.get_mut(&erasure).expect("known");
                        row.restart(recovery.id, now);
                    }
                    self.set(|recovery| recovery.waiting_restarted = true);
                }
                RecoveryTask::ReadJournal { after } => {
                    let Ok(page) = now_or_never(eraser.read(after.as_deref())) else {
                        return Ok(());
                    };
                    let mut state = look(&self.shared);
                    let mut db = state.db.clone();
                    let lines = recovery.lines(&page);
                    let applied = lines.and_then(|lines| {
                        let mut lines = lines.into_iter();
                        lines.try_for_each(|line| apply_line(&mut db, line, &recovery, state.now()))
                    });
                    match applied {
                        Ok(()) => {
                            state.db = db;
                            let recovery = state.db.recovery.as_mut().expect("begun");
                            recovery.page_applied(&page);
                        }
                        Err(stop) => {
                            state.db.stop = Some(stop);
                            return Ok(());
                        }
                    }
                }
                RecoveryTask::RunSteps => {
                    let replayed: Vec<Uuid> = {
                        let state = look(&self.shared);
                        let books = state.db.books.values();
                        let round = books.filter(|book| book.round_id() == recovery.id);
                        round.map(|book| book.erasure()).collect()
                    };
                    for erasure in &replayed {
                        self.run_steps(&eraser, *erasure, fuse)?;
                    }
                    let mut state = look(&self.shared);
                    let (now, base) = (state.now(), state.base);
                    let known = state.db.known.clone();
                    let books: Vec<_> = replayed
                        .iter()
                        .map(|id| state.db.books[id].clone())
                        .collect();
                    let recovery = state.db.recovery.as_mut().expect("begun");
                    if recovery.finish(&books, &known, now) {
                        state.db.mark = base;
                    }
                    return Ok(());
                }
                RecoveryTask::Nothing => return Ok(()),
            }
        }
    }

    fn base_of(&self, recovery: Uuid) -> u32 {
        number(recovery) - 500
    }

    fn set(&self, change: impl FnOnce(&mut Recovery)) {
        change(look(&self.shared).db.recovery.as_mut().expect("begun"));
    }
}

fn number(number: Uuid) -> u32 {
    u32::try_from(number.as_u128()).expect("a number of the test world")
}

fn apply_line(
    db: &mut Db,
    line: &oxi_auth_core::erasure::JournalLine,
    recovery: &Recovery,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), oxi_auth_core::erasure::ReplayStop> {
    let erasure = line.erasure();
    let links: Vec<MergeLink> = db.merges.iter().map(|merge| merge.link).collect();
    let (known, book) = (db.erasures.get(&erasure), db.books.get(&erasure));
    let Some(applied) = replay(line, known, book, &links, recovery, now)? else {
        return Ok(());
    };
    for merge in applied.undo_first {
        separate(db, merge);
    }
    for other in db.erasures.values_mut() {
        other.cover(&applied.book);
    }
    db.erasures.insert(erasure, applied.erasure);
    db.books.insert(erasure, applied.book);
    Ok(())
}

fn apply(db: &mut Db, effects: &[Effect]) {
    for effect in effects {
        match effect {
            Effect::MarkLeaving(person) => {
                db.status.insert(number(*person), Status::Leaving);
            }
            Effect::TakeBack { person, .. } => {
                db.status.insert(number(*person), Status::Active);
            }
            _ => {}
        }
    }
}

fn merge(db: &mut Db, kept: Who, gone: Who) {
    let active = |who| db.status[&who] == Status::Active;
    if kept == gone || !active(kept) || !active(gone) {
        return;
    }
    let number = db.next_merge;
    db.next_merge += 1;
    let theirs = db.addresses.iter_mut().filter(|row| row.with == gone);
    let mut moved = vec![];
    for address in theirs {
        address.with = kept;
        moved.push(address.of);
    }
    db.status.insert(gone, Status::Merged);
    db.merges.push(Merge {
        link: MergeLink {
            merge: Uuid::from_u128(u128::from(number) + 10_000),
            number,
            kept: id(kept),
            gone: id(gone),
            undone: false,
        },
        kept,
        gone,
        moved,
    });
}

/// The new version writes its step down and starts to keep something more about people.
fn introduce(db: &mut Db, fill: bool) {
    if !db.known.iter().any(|step| step.name == code(NEW.name)) {
        db.known.push(NEW.known());
        let living = db
            .status
            .iter()
            .filter(|(_, status)| **status != Status::Erased);
        let living: Vec<Who> = living.map(|(who, _)| *who).collect();
        if fill {
            db.loyalty.extend(living);
        }
    }
}
