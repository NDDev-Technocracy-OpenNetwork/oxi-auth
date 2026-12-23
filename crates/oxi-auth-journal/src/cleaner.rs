//! Taking old lines out of the journal, with a key of its own.
//!
//! First a signed anchor says up to where the journal is cleaned and which link the chain goes on
//! from, then the lines go, then their links. Whatever stops it in between, a reader starts after
//! the anchor, and the next cleaning takes away what is left.

use chrono::{DateTime, Utc};
use oxi_auth_core::erasure::{JournalLine, LineError};
use thiserror::Error;

use crate::bucket::{Bucket, Created, Object, StorageError};
use crate::journal::{
    ANCHORS, Anchor, CHAIN, Damage, Head, LINES, Link, S3Journal, Trouble, damage, numbered,
    untouched,
};
use crate::sealed;
use crate::settings::Settings;
use crate::start::{StartError, reach};

/// Lines behind one anchor.
const AT_ONCE: usize = 100;

/// Removes the oldest lines. It needs an access key that may delete versions, and the server must
/// not have that one.
#[derive(Clone)]
pub struct Cleaner {
    journal: S3Journal,
}

/// How far a cleaning came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cleaned {
    pub lines: u64,
    /// The line it stopped at. `None`: the journal is empty now.
    pub stopped: Option<Stop>,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The caller keeps this line.
    Kept,
    /// The bucket does not let it go before that.
    Locked { until: DateTime<Utc> },
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CleanError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Cleaning would hide what has happened there.
    #[error("the journal is damaged at {place}: {why}")]
    Damaged { place: String, why: LineError },
}

impl From<Trouble> for CleanError {
    fn from(trouble: Trouble) -> Self {
        match trouble {
            Trouble::Storage(error) => Self::Storage(error),
            Trouble::Damage(damage) => damage.into(),
        }
    }
}

impl From<Damage> for CleanError {
    fn from(Damage { place, why }: Damage) -> Self {
        Self::Damaged { place, why }
    }
}

/// A line that may go, and the versions to delete.
struct Leaving {
    link: Object,
    line: Object,
}

impl Cleaner {
    /// The same settings as the journal has, with the other access key.
    pub async fn open(settings: Settings) -> Result<Self, StartError> {
        let bucket = reach(&settings).await?;
        Ok(Self {
            journal: S3Journal::new(bucket, settings.keys),
        })
    }

    #[cfg(test)]
    pub(crate) const fn of(journal: S3Journal) -> Self {
        Self { journal }
    }

    fn bucket(&self) -> &Bucket {
        &self.journal.bucket
    }

    /// Remove the oldest lines up to the first one that stays. A line in the middle never goes
    /// alone: the chain would have a hole.
    ///
    /// `finished` answers when the erasure was finished if the line may go, that is if
    /// [`keep_line`] says `None`, and `None` if it has to stay. A copy of the database made before
    /// the latest of these moments is no longer brought up to date by this journal.
    ///
    /// [`keep_line`]: oxi_auth_core::erasure::keep_line
    pub async fn clean(
        &self,
        mut finished: impl FnMut(&JournalLine) -> Option<DateTime<Utc>>,
    ) -> Result<Cleaned, CleanError> {
        let mut anchor = self.journal.anchor().await?;
        self.remove_leftovers(anchor.as_ref()).await?;
        let mut lines = 0;
        loop {
            let from = anchor.clone().map(Head::from).unwrap_or_default();
            let since = anchor.as_ref().map(|anchor| anchor.complete_since);
            let (leaving, next, stopped) = self.choose(from, since, &mut finished).await?;
            if let Some(next) = next {
                self.put_anchor(&next).await?;
                for one in &leaving {
                    self.destroy(&one.line).await?;
                }
                for one in &leaving {
                    self.destroy(&one.link).await?;
                }
                lines += leaving.len() as u64;
                anchor = Some(next);
                self.remove_former_anchors(anchor.as_ref()).await?;
            }
            // A full portion that met no obstacle: more lines may follow.
            if stopped.is_some() || leaving.len() < AT_ONCE {
                return Ok(Cleaned { lines, stopped });
            }
        }
    }

    /// The next portion of lines that may go, and the anchor that lets them.
    async fn choose(
        &self,
        mut head: Head,
        mut since: Option<DateTime<Utc>>,
        finished: &mut impl FnMut(&JournalLine) -> Option<DateTime<Utc>>,
    ) -> Result<(Vec<Leaving>, Option<Anchor>, Option<Stop>), CleanError> {
        let after = numbered(CHAIN, head.seq);
        let (links, _) = self.bucket().list(CHAIN, Some(&after), AT_ONCE).await?;
        let mut leaving = Vec::new();
        let mut stopped = None;
        for link_object in links.into_iter().take(AT_ONCE) {
            let next = crate::journal::next_seq(head.seq)?;
            let expected = numbered(CHAIN, next);
            if link_object.place != expected {
                return Err(damage(expected, "the link is gone").into());
            }
            let (link, next) = self.journal.link(&link_object, Some(&head.digest)).await?;
            let line = self.journal.line_of(&link).await?;
            let Some(finished_at) = finished(&line) else {
                stopped = Some(Stop::Kept);
                break;
            };
            let line_object = self.line_object(&link).await?;
            if let Some(until) = self.lock_of([&link_object, &line_object]).await? {
                stopped = Some(Stop::Locked { until });
                break;
            }
            since = since.max(Some(finished_at));
            head = next;
            leaving.push(Leaving {
                link: link_object,
                line: line_object,
            });
        }
        let anchor = since.filter(|_| !leaving.is_empty()).map(|since| Anchor {
            seq: head.seq,
            digest: head.digest,
            complete_since: since,
        });
        Ok((leaving, anchor, stopped))
    }

    async fn line_object(&self, link: &Link) -> Result<Object, CleanError> {
        let place = format!("{LINES}{}", link.erasure);
        let found = self.bucket().find(&place).await?;
        found.ok_or_else(|| damage(place, "the line is gone").into())
    }

    /// The latest moment until which the bucket keeps one of these, if it is still ahead.
    async fn lock_of(&self, objects: [&Object; 2]) -> Result<Option<DateTime<Utc>>, CleanError> {
        let mut latest = None;
        for object in objects {
            let version = untouched(object)?;
            latest = latest.max(self.bucket().locked_until(&object.place, version).await?);
        }
        Ok(latest.filter(|until| *until > Utc::now()))
    }

    async fn put_anchor(&self, anchor: &Anchor) -> Result<(), CleanError> {
        let place = numbered(ANCHORS, anchor.seq);
        let text = sealed::seal(&self.journal.keys, &place, anchor).map_err(|why| {
            CleanError::Damaged {
                place: place.clone(),
                why,
            }
        })?;
        match self.bucket().create(&place, text).await? {
            Created::New => Ok(()),
            // Another cleaning is at work, or the answer to this write was lost: ask once more.
            Created::Exists => Err(StorageError::Busy.into()),
        }
    }

    async fn destroy(&self, object: &Object) -> Result<(), CleanError> {
        let version = untouched(object)?;
        Ok(self.bucket().destroy(&object.place, version).await?)
    }

    /// Lines and links behind the anchor: a former cleaning stopped before it took them away.
    async fn remove_leftovers(&self, anchor: Option<&Anchor>) -> Result<(), CleanError> {
        let Some(anchor) = anchor else {
            return Ok(());
        };
        let last = numbered(CHAIN, anchor.seq);
        let (links, _) = self.bucket().list(CHAIN, None, AT_ONCE).await?;
        for object in links.iter().take_while(|object| object.place <= last) {
            let (link, _) = self.journal.link(object, None).await?;
            let line = format!("{LINES}{}", link.erasure);
            if let Some(line) = self.bucket().find(&line).await? {
                self.destroy(&line).await?;
            }
            self.destroy(object).await?;
        }
        self.remove_former_anchors(Some(anchor)).await
    }

    /// Only the last anchor counts. One the bucket still keeps goes the next time.
    async fn remove_former_anchors(&self, last: Option<&Anchor>) -> Result<(), CleanError> {
        let Some(last) = last.map(|anchor| numbered(ANCHORS, anchor.seq)) else {
            return Ok(());
        };
        let (anchors, _) = self.bucket().list(ANCHORS, None, usize::MAX).await?;
        for object in anchors.iter().filter(|object| object.place < last) {
            let version = untouched(object)?;
            let until = self.bucket().locked_until(&object.place, version).await?;
            if until.is_none_or(|until| until <= Utc::now()) {
                self.destroy(object).await?;
            }
        }
        Ok(())
    }
}
