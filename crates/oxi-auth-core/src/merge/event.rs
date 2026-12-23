//! Events for the project. Numbers only: no addresses, no names, no permissions.
//!
//! An event may come twice and is recognized by `merge`. Events about one person are ordered by
//! `number`; for one merge, a separation always comes after the merge.
//!
//! The project moves its own fields by the event. It stores `merge` with a
//! [`Moved`](super::Moved) pair for every field, and on [`PersonsSeparated`] returns the fields for
//! which [`Moved::undo`](super::Moved::undo) says so. After `undo_until` the pairs can be deleted;
//! no separate event comes at that moment.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::change::{Binding, Change, MergeRecord};

/// Two records became one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonsMerged {
    pub merge: Uuid,
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    /// `gone` and everybody joined into it before.
    pub absorbed: Vec<Uuid>,
    /// Rows that went over to `kept` or changed their state.
    pub bindings: Vec<Binding>,
    pub merged_at: DateTime<Utc>,
    pub undo_until: DateTime<Utc>,
}

/// A merge was undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonsSeparated {
    pub merge: Uuid,
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    /// `gone` and everybody joined into it before: they are separated from `kept` too.
    pub absorbed: Vec<Uuid>,
    /// Rows that went back or changed their state.
    pub returned: Vec<Binding>,
    /// Rows of the merge that stay as they are, because they were changed later.
    pub stayed: Vec<Binding>,
    pub separated_at: DateTime<Utc>,
}

impl PersonsMerged {
    pub(super) fn of(record: &MergeRecord) -> Self {
        Self {
            merge: record.id,
            number: record.number,
            kept: record.kept,
            gone: record.gone,
            absorbed: record.absorbed.clone(),
            bindings: bindings(&record.changes),
            merged_at: record.merged_at,
            undo_until: record.undo_until,
        }
    }
}

pub(super) fn bindings(changes: &[Change]) -> Vec<Binding> {
    let written = changes.iter().filter(|change| change.is_changed());
    let mut bindings: Vec<Binding> = written.filter_map(Change::binding).collect();
    bindings.sort_unstable();
    bindings.dedup();
    bindings
}
