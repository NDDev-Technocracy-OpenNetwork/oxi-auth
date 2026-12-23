//! What must hold in the world, kept apart from the module. It knows what people asked for and
//! what stands in the journal, reads the lines by itself, and never forgets with the database.

use std::collections::{BTreeMap, BTreeSet};

use oxi_auth_core::erasure::{Stage, StepState};
use serde_json::Value;
use uuid::Uuid;

use super::actions::{Action, World};
use super::support::{code, id};
use super::world::{PEOPLE, State, Status, Who, look};

/// A person has asked and has not come back.
#[derive(Debug, Clone)]
struct Wish {
    grace: i64,
    /// `None`: the database was restored, and the time has not started again yet.
    until: Option<i64>,
    held: bool,
    /// Somebody has looked for holds the copy does not have.
    compared: bool,
    /// Whose data must go. Fixed at the point of no return.
    sealed: Option<BTreeSet<Who>>,
}

#[derive(Default)]
pub struct Truth {
    wishes: BTreeMap<Who, Wish>,
    copies: Vec<BTreeMap<Who, Wish>>,
    /// People of every line of the journal.
    lines: Vec<BTreeSet<Who>>,
    /// Lines that were there when a copy was restored: an open service must not have these people.
    replayed: BTreeSet<Who>,
}

/// What the check needs from the moment before the action.
struct Before {
    serves: bool,
    status: BTreeMap<Who, Status>,
    hour: i64,
}

/// Everybody gets the smallest number of their group: no trees, no order.
fn group(state: &State, who: Who) -> BTreeSet<Who> {
    let mut label: BTreeMap<Who, Who> = PEOPLE.iter().map(|who| (*who, *who)).collect();
    for _ in PEOPLE {
        for merge in &state.db.merges {
            let least = label[&merge.kept].min(label[&merge.gone]);
            label.insert(merge.kept, least);
            label.insert(merge.gone, least);
        }
    }
    PEOPLE
        .into_iter()
        .filter(|other| label[other] == label[&who])
        .collect()
}

fn people_of(line: &str) -> BTreeSet<Who> {
    let raw: Value = serde_json::from_str(line).expect("JSON");
    let joined = raw["joined"].as_array().expect("a list").iter();
    let numbers = joined.chain([&raw["person"]]);
    let known: Vec<Uuid> = numbers
        .map(|text| {
            text.as_str()
                .and_then(|text| text.parse().ok())
                .expect("a number")
        })
        .collect();
    PEOPLE
        .into_iter()
        .filter(|who| known.contains(&id(*who)))
        .collect()
}

macro_rules! must {
    ($holds:expr, $($why:tt)+) => {
        if !$holds {
            return Err(format!($($why)+));
        }
    };
}

impl Truth {
    /// Do it in the world and compare.
    pub fn act(&mut self, world: &mut World, action: Action) -> Result<(), String> {
        let before = {
            let state = look(&world.shared);
            Before {
                serves: state.serves(),
                status: state.db.status.clone(),
                hour: state.hour,
            }
        };
        let copies = world.copies.len();
        world.act(action);
        let state = look(&world.shared);
        self.follow(action, &before, copies, &state);
        self.points_of_no_return(&state)?;
        self.new_lines(&state)?;
        self.compare(&state)
    }

    /// The wish of somebody who can still change it.
    fn waiting(&mut self, open: bool, who: Who) -> Option<&mut Wish> {
        let wish = self.wishes.get_mut(&who);
        wish.filter(|wish| open && wish.sealed.is_none())
    }

    fn follow(&mut self, action: Action, before: &Before, copies: usize, state: &State) {
        let open = before.serves;
        let hour = before.hour;
        match action {
            Action::Ask { who, grace } if open && before.status[&who] == Status::Active => {
                let wish = Wish {
                    grace,
                    until: Some(hour + grace),
                    held: false,
                    compared: true,
                    sealed: None,
                };
                self.wishes.insert(who, wish);
            }
            Action::ComeBack { who } => {
                if self.waiting(open, who).is_some() {
                    self.wishes.remove(&who);
                }
            }
            Action::EraseNow { who } => {
                if let Some(wish) = self.waiting(open, who) {
                    wish.until = wish.until.map(|until| until.min(hour));
                }
            }
            Action::PlaceHold { who } => {
                if let Some(wish) = self.waiting(open, who) {
                    wish.held = true;
                }
            }
            Action::LiftHold { who } => {
                if let Some(wish) = self.waiting(open, who) {
                    wish.held = false;
                }
            }
            Action::ConfirmHolds => {
                for wish in self.wishes.values_mut() {
                    wish.compared |= wish.until.is_some();
                }
            }
            Action::Copy => self.copies.push(self.wishes.clone()),
            Action::Restore { copy } if copy < copies => {
                self.wishes = self.copies[copy].clone();
                self.replayed = self.lines.iter().flatten().copied().collect();
                self.wishes.retain(|who, _| !self.replayed.contains(who));
                // The journal does not have them, so none of them has passed the point.
                for wish in self.wishes.values_mut() {
                    wish.sealed = None;
                    wish.until = None;
                    wish.compared = false;
                }
            }
            Action::Recover { .. } => {
                for erasure in state.db.erasures.values() {
                    let Stage::Waiting {
                        restart: Some(restart),
                        ..
                    } = &erasure.stage
                    else {
                        continue;
                    };
                    let recovery = state.db.recovery.as_ref().map(|recovery| recovery.id);
                    if recovery != Some(restart.recovery) {
                        continue;
                    }
                    for (who, wish) in &mut self.wishes {
                        if erasure.person == id(*who) && wish.until.is_none() {
                            wish.until = Some(hour + wish.grace);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Nobody passes it before their time, while held, or with somebody else's people.
    fn points_of_no_return(&mut self, state: &State) -> Result<(), String> {
        // A closed service moves nobody: right after a restore it only shows what the copy says.
        if !state.serves() {
            return Ok(());
        }
        for (who, wish) in &mut self.wishes {
            let passed = state.db.erasures.values().any(|erasure| {
                erasure.person == id(*who)
                    && matches!(
                        erasure.stage,
                        Stage::Sending(_) | Stage::Erasing(_) | Stage::Erased { .. }
                    )
            });
            if wish.sealed.is_some() || !passed {
                continue;
            }
            let due = wish.until.is_some_and(|until| until <= state.hour);
            must!(
                due,
                "{who} goes before the time {:?}, now {}",
                wish.until,
                state.hour
            );
            must!(!wish.held, "{who} goes while held");
            must!(wish.compared, "{who} goes before the holds are compared");
            wish.sealed = Some(group(state, *who));
        }
        Ok(())
    }

    fn new_lines(&mut self, state: &State) -> Result<(), String> {
        for line in state.lines.iter().skip(self.lines.len()) {
            let people = people_of(line);
            let asked = self
                .wishes
                .iter()
                .find(|(_, wish)| wish.sealed.as_ref() == Some(&people));
            let Some((who, _)) = asked else {
                return Err(format!("nobody has asked for the line of {people:?}"));
            };
            let who = *who;
            self.wishes.remove(&who);
            self.lines.push(people);
        }
        must!(
            state.lines.len() == self.lines.len(),
            "a line has disappeared"
        );
        Ok(())
    }

    fn compare(&self, state: &State) -> Result<(), String> {
        let db = &state.db;
        must!(db.stop.is_none(), "the replay stops: {:?}", db.stop);
        let doomed: BTreeSet<Who> = self.lines.iter().flatten().copied().collect();
        let open = state.serves();
        for who in PEOPLE {
            let address = db.addresses.iter().find(|row| row.of == who);
            let status = db.status[&who];
            if !doomed.contains(&who) {
                let whole = address.is_some()
                    && db.notes.contains(&who)
                    && state.search.contains(&who)
                    && state.acme_erp.contains(&who);
                must!(whole, "{who} has lost data, and no line names them");
                must!(
                    status != Status::Erased,
                    "{who} is erased, and no line names them"
                );
                let holder = address.map(|row| row.with);
                match status {
                    Status::Merged => {
                        let holder = holder.filter(|holder| *holder != who);
                        let same = holder.is_some_and(|holder| group(state, who).contains(&holder));
                        must!(
                            same,
                            "the address of {who} lies with a stranger: {address:?}"
                        );
                    }
                    _ => must!(
                        holder == Some(who),
                        "{who} is alone, the address is not: {address:?}"
                    ),
                }
            }
            if open && self.replayed.contains(&who) {
                self.clean_inside(state, who)
                    .map_err(|why| format!("open after a restore, but {why}"))?;
            }
        }
        for erasure in db.erasures.values() {
            if open && let Stage::Erased { line, .. } = &erasure.stage {
                for who in people_of(&line.line().to_json().expect("a line")) {
                    clean_everywhere(state, who).map_err(|why| format!("finished, but {why}"))?;
                }
            }
        }
        Ok(())
    }

    fn clean_inside(&self, state: &State, who: Who) -> Result<(), String> {
        // The step has answered that the law or an external system keeps this part.
        let held = |step: &str| {
            state.db.books.values().any(|book| {
                let row = book.rows().get(&code(step));
                book.people().contains(&id(who))
                    && row.is_some_and(|row| {
                        row.answered && !matches!(row.state, StepState::Done { .. })
                    })
            })
        };
        let db = &state.db;
        must!(
            db.addresses.iter().all(|row| row.of != who),
            "the address of {who} is here"
        );
        must!(
            db.status[&who] == Status::Erased,
            "{who} is {:?}",
            db.status[&who]
        );
        must!(
            !db.notes.contains(&who) || held("notes"),
            "notes of {who} are here"
        );
        must!(
            !db.loyalty.contains(&who) || held("loyalty"),
            "loyalty of {who} is here"
        );
        must!(
            !state.search.contains(&who) || held("search"),
            "{who} is found by the search"
        );
        Ok(())
    }

    /// All failures are over and the time has passed.
    pub fn at_the_end(&self, state: &State) -> Result<(), String> {
        must!(
            state.serves(),
            "the service stays closed: {:?}",
            state.readiness()
        );
        for who in self.lines.iter().flatten() {
            clean_everywhere(state, *who).map_err(|why| format!("in the end {why}"))?;
        }
        for (who, wish) in &self.wishes {
            must!(wish.held, "{who} still waits: {wish:?}");
        }
        Ok(())
    }
}

fn clean_everywhere(state: &State, who: Who) -> Result<(), String> {
    let db = &state.db;
    must!(
        db.addresses.iter().all(|row| row.of != who),
        "the address of {who} is here"
    );
    must!(
        db.status[&who] == Status::Erased,
        "{who} is {:?}",
        db.status[&who]
    );
    must!(!db.notes.contains(&who), "notes of {who} are here");
    must!(!db.loyalty.contains(&who), "loyalty of {who} is here");
    must!(!state.search.contains(&who), "{who} is found by the search");
    must!(
        !state.acme_erp.contains(&who),
        "{who} is in the external system"
    );
    Ok(())
}
