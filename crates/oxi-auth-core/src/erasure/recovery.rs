//! After the database was restored from a copy: the journal is replayed before anybody is served.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use super::event::{Effect, ErasureEvent};
use super::journal::{Acknowledged, JournalEntry, JournalLine, JournalPage, LineError};
use super::request::{By, Erasure, Grace, Restart, Stage, StageError};
use super::steps::{KnownStep, StepBook};
use crate::merge::{Joined, MergeLink, joined_records};

/// One restore, a row of the storage. Every part may be repeated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    pub id: Uuid,
    /// The last moment the restored database knows.
    pub copy_made_at: DateTime<Utc>,
    pub started_at: DateTime<Utc>,
    /// Sessions and access keys: the copy does not remember later revocations.
    pub access_closed: bool,
    pub signing_keys_replaced: bool,
    pub waiting_restarted: bool,
    /// Pages of the journal read so far.
    pub cursor: Option<String>,
    pub journal_read: bool,
    pub finished_at: Option<DateTime<Utc>>,
}

/// What to do next. The order matters only for the first two: they stop what was revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryTask {
    CloseAllAccess,
    ReplaceSigningKeys,
    /// Read the page, apply its lines with [`replay`], and pass it to [`Recovery::page_applied`].
    ReadJournal {
        after: Option<String>,
    },
    /// [`Erasure::restart`] for every request. After the journal: by then it is known which of
    /// them it has.
    RestartWaiting,
    /// Run the steps until every erasure is clean inside, then [`Recovery::finish`].
    RunSteps,
    Nothing,
}

/// The journal cannot bring the copy up to date. The service stays not ready.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReplayStop {
    #[error("line {place} of the erasure journal cannot be read: {why}")]
    Unreadable { place: String, why: LineError },
    /// Erasures between the copy and this moment are unknown to everybody.
    #[error("the journal starts at {complete_since}, the copy was made at {copy_made_at}")]
    TooShort {
        complete_since: DateTime<Utc>,
        copy_made_at: DateTime<Utc>,
    },
    /// Two different lines have one number, and nobody knows which of them is true.
    #[error("the journal has two different lines of erasure {erasure}")]
    TwoLines { erasure: Uuid },
}

impl Recovery {
    pub fn begin(id: Uuid, copy_made_at: DateTime<Utc>, now: DateTime<Utc>) -> Self {
        Self {
            id,
            copy_made_at,
            started_at: now,
            access_closed: false,
            signing_keys_replaced: false,
            waiting_restarted: false,
            cursor: None,
            journal_read: false,
            finished_at: None,
        }
    }

    pub fn next(&self) -> RecoveryTask {
        if self.finished_at.is_some() {
            RecoveryTask::Nothing
        } else if !self.access_closed {
            RecoveryTask::CloseAllAccess
        } else if !self.signing_keys_replaced {
            RecoveryTask::ReplaceSigningKeys
        } else if !self.journal_read {
            RecoveryTask::ReadJournal {
                after: self.cursor.clone(),
            }
        } else if !self.waiting_restarted {
            RecoveryTask::RestartWaiting
        } else {
            RecoveryTask::RunSteps
        }
    }

    /// Lines of a page, if all of it can be trusted.
    pub fn lines<'p>(&self, page: &'p JournalPage) -> Result<Vec<&'p JournalLine>, ReplayStop> {
        if let Some(complete_since) = page.complete_since
            && complete_since >= self.copy_made_at
        {
            return Err(ReplayStop::TooShort {
                complete_since,
                copy_made_at: self.copy_made_at,
            });
        }
        page.entries
            .iter()
            .map(|entry| match entry {
                JournalEntry::Line(line) => Ok(line),
                JournalEntry::Unreadable { place, why } => Err(ReplayStop::Unreadable {
                    place: place.clone(),
                    why: why.clone(),
                }),
            })
            .collect()
    }

    /// Every line of the page is applied, in the same transaction.
    pub fn page_applied(&mut self, page: &JournalPage) {
        match &page.next {
            Some(next) => self.cursor = Some(next.clone()),
            None => self.journal_read = true,
        }
    }

    /// The last check before the service opens. `books` are the steps of every erasure the
    /// journal has.
    pub fn finish<'b>(
        &mut self,
        books: impl IntoIterator<Item = &'b StepBook>,
        known: &[KnownStep],
        now: DateTime<Utc>,
    ) -> bool {
        let clean = self.next() == RecoveryTask::RunSteps
            && books
                .into_iter()
                .all(|book| book.round_id() == self.id && book.is_clean_inside(known));
        if clean {
            self.finished_at = Some(now);
        }
        clean
    }
}

/// How to apply one line of the journal to the copy.
#[derive(Debug, Clone, PartialEq)]
pub struct Replay {
    pub erasure: Erasure,
    pub book: StepBook,
    /// Merges of the copy to undo before the steps, in this order.
    ///
    /// The line says who was one person at the point of no return, and the copy may say otherwise.
    /// Without the undo an address of the erased person stays with somebody else, or somebody else
    /// goes away with them.
    pub undo_first: Vec<Uuid>,
}

/// Apply a line to the restored database. `known` is the request with the same number, if the
/// copy has one, `applied` its steps, and `merges` the whole history of merges in the copy.
/// `None` is the answer when this round has the line.
///
/// The journal is right whatever the copy says about this request, even that the person came back:
/// with several restores the copy may come from a course of events that was abandoned. A line is
/// written only when the person is really erased.
///
/// The person may be missing in the copy: the steps run all the same, because other stores were not
/// restored with the database. The storage keeps the numbers of [`StepBook::people`] forever.
pub fn replay(
    line: &JournalLine,
    known: Option<&Erasure>,
    applied: Option<&StepBook>,
    merges: &[MergeLink],
    recovery: &Recovery,
    now: DateTime<Utc>,
) -> Result<Option<Replay>, ReplayStop> {
    let erasure = line.erasure();
    let unreadable = |why| ReplayStop::Unreadable {
        place: format!("lines/{erasure}"),
        why,
    };
    if known.is_some_and(|known| known.person != line.person()) {
        return Err(ReplayStop::TwoLines { erasure });
    }
    if applied.is_some_and(|book| book.round_id() == recovery.id) {
        let same = known.is_some_and(|known| match &known.stage {
            Stage::Erasing(had) | Stage::Erased { line: had, .. } => had.line() == line,
            _ => false,
        });
        return if same {
            Ok(None)
        } else {
            Err(ReplayStop::TwoLines { erasure })
        };
    }
    let people: BTreeSet<Uuid> = match line.joined() {
        Some(joined) => std::iter::once(line.person())
            .chain(joined.iter().copied())
            .collect(),
        None => {
            let Joined { kept, absorbed } = joined_records(line.person(), merges);
            std::iter::once(kept).chain(absorbed).collect()
        }
    };
    let stage = Stage::Erasing(Acknowledged::read_back(line.clone(), now).map_err(unreadable)?);
    let erasure = match known {
        Some(known) => Erasure {
            stage,
            holds: Vec::new(),
            ..known.clone()
        },
        None => Erasure {
            id: erasure,
            person: line.person(),
            asked_at: line.sealed_at(),
            grace: Grace::None,
            due_by: None,
            blocked: false,
            holds: Vec::new(),
            stage,
        },
    };
    Ok(Some(Replay {
        book: StepBook::round(erasure.id, recovery.id, people.iter().copied().collect()),
        undo_first: crossing(&people, merges),
        erasure,
    }))
}

/// Merges with one end inside and one outside, together with every later merge of either end:
/// they are undone from the last one.
fn crossing(people: &BTreeSet<Uuid>, merges: &[MergeLink]) -> Vec<Uuid> {
    let live = || merges.iter().filter(|link| !link.undone);
    let crosses = |link: &&MergeLink| people.contains(&link.kept) != people.contains(&link.gone);
    let mut undo: Vec<MergeLink> = live().filter(crosses).copied().collect();
    let mut checked = 0;
    while let Some(link) = undo.get(checked).copied() {
        checked += 1;
        let pair = [link.kept, link.gone];
        for later in live() {
            let touches = pair.contains(&later.kept) || pair.contains(&later.gone);
            if later.number > link.number && touches && !undo.contains(later) {
                undo.push(*later);
            }
        }
    }
    undo.sort_unstable_by_key(|link| std::cmp::Reverse(link.number));
    undo.into_iter().map(|link| link.merge).collect()
}

/// A request that waits after a restore, as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingAfterRestore {
    pub erasure: Uuid,
    pub asked_at: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub due_by: Option<DateTime<Utc>>,
    /// The new date is later than the term of the law. The operator decides, see
    /// [`Erasure::bring_forward`].
    pub beyond_term: bool,
    pub holds: usize,
    pub holds_confirmed: bool,
}

impl Erasure {
    /// Start the time to come back again. The person may have come back after the copy was made,
    /// and an erasure cannot be taken back, so the restored date is not trusted.
    ///
    /// A line that was on its way waits again too. The journal has been read to its end and does
    /// not have it, so nothing is erased, and the person may have come back all the same.
    pub fn restart(&mut self, recovery: Uuid, now: DateTime<Utc>) -> Vec<Effect> {
        match &self.stage {
            Stage::Waiting {
                restart: Some(known),
                ..
            } if known.recovery == recovery => return Vec::new(),
            Stage::Waiting { .. } | Stage::Sending(_) => {}
            _ => return Vec::new(),
        }
        let until = now
            .checked_add_signed(self.grace.length())
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        self.stage = Stage::Waiting {
            until,
            restart: Some(Restart {
                recovery,
                holds_confirmed: false,
            }),
        };
        vec![Effect::Tell(ErasureEvent::Restarted {
            erasure: self.id,
            person: self.person,
            until,
        })]
    }

    pub fn after_restore(&self) -> Option<WaitingAfterRestore> {
        let Stage::Waiting {
            until,
            restart: Some(restart),
        } = self.stage
        else {
            return None;
        };
        Some(WaitingAfterRestore {
            erasure: self.id,
            asked_at: self.asked_at,
            until,
            due_by: self.due_by,
            beyond_term: self.due_by.is_some_and(|due| due < until),
            holds: self.holds.len(),
            holds_confirmed: restart.holds_confirmed,
        })
    }

    /// The operator has compared the holds: those placed after the copy are placed again.
    pub fn confirm_holds(&mut self, recovery: Uuid, by: By) -> Result<(), StageError> {
        self.waiting()?;
        if by != By::Operator {
            return Err(StageError::OnlyOperator);
        }
        match &mut self.stage {
            Stage::Waiting {
                restart: Some(restart),
                ..
            } if restart.recovery == recovery => {
                restart.holds_confirmed = true;
                Ok(())
            }
            _ => Err(StageError::AnotherRestore),
        }
    }

    /// The operator decides that the term of the law matters more than the new date.
    pub fn bring_forward(
        &mut self,
        date: DateTime<Utc>,
        by: By,
        now: DateTime<Utc>,
    ) -> Result<(), StageError> {
        self.waiting()?;
        if by != By::Operator {
            return Err(StageError::OnlyOperator);
        }
        let allowed = self
            .after_restore()
            .is_some_and(|waiting| (now..=waiting.until).contains(&date));
        if !allowed {
            return Err(StageError::DateNotAllowed);
        }
        self.set_until(date);
        Ok(())
    }

    /// The person is erased by another request, found in the journal.
    pub fn cover(&mut self, book: &StepBook) {
        let open = matches!(self.stage, Stage::Waiting { .. } | Stage::Sending(_));
        if open && self.id != book.erasure() && book.people().contains(&self.person) {
            self.stage = Stage::Covered { by: book.erasure() };
        }
    }
}

/// Is this the database the service has worked with? The storage keeps a mark for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseMark {
    Same,
    Changed,
    Unknown,
}

/// The journal compared with the database, at startup and from time to time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalCheck {
    /// The database knows every line.
    Known,
    /// The journal has lines the database does not know: the database is older.
    UnknownLines(usize),
    Unreachable,
}

/// Why the service must not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotReady {
    /// The database was restored, and nobody has started a [`Recovery`].
    RecoveryNeeded,
    Recovering(RecoveryTask),
    Stopped(ReplayStop),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    /// People are served, but nobody can be erased.
    ReadyWithoutJournal,
    NotReady(NotReady),
}

/// May the service open? `recovery` is the last one, `stop` is what its replay ended with.
///
/// A restart next to a silent journal is no reason to close: the database is the same.
pub fn readiness(
    base: BaseMark,
    recovery: Option<&Recovery>,
    stop: Option<&ReplayStop>,
    journal: JournalCheck,
) -> Readiness {
    if let Some(open) = recovery.filter(|recovery| recovery.finished_at.is_none()) {
        return Readiness::NotReady(match stop {
            Some(stop) => NotReady::Stopped(stop.clone()),
            None => NotReady::Recovering(open.next()),
        });
    }
    match (base, journal) {
        (BaseMark::Same, JournalCheck::Known) => Readiness::Ready,
        (BaseMark::Same, JournalCheck::Unreachable) => Readiness::ReadyWithoutJournal,
        _ => Readiness::NotReady(NotReady::RecoveryNeeded),
    }
}
