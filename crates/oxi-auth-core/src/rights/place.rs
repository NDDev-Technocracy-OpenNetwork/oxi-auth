//! Places of one organization as a tree of paths.

use std::collections::HashMap;

use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

/// Whether work goes on at a place. A status this version does not know closes the place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceStatus {
    Active,
    Suspended,
    Unrecognized,
}

impl From<&str> for PlaceStatus {
    fn from(code: &str) -> Self {
        match code {
            "active" => Self::Active,
            "suspended" => Self::Suspended,
            _ => Self::Unrecognized,
        }
    }
}

/// Why a path or a set of places cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlaceError {
    #[error("the path of a place is empty")]
    EmptyPath,
    #[error("place {place} is met twice in one path")]
    RepeatedInPath { place: Uuid },
    #[error("place {place} is given twice")]
    Duplicate { place: Uuid },
    #[error("place {place} came without the place above it")]
    ParentMissing { place: Uuid },
    #[error("places of two organizations came together: {first} and {second}")]
    TwoRoots { first: Uuid, second: Uuid },
}

/// The way from the root of an organization down to a place, both included.
///
/// It is never empty: an empty path would be a beginning of every other one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PlacePath {
    root: Uuid,
    place: Uuid,
    ids: Vec<Uuid>,
}

impl TryFrom<Vec<Uuid>> for PlacePath {
    type Error = PlaceError;

    fn try_from(ids: Vec<Uuid>) -> Result<Self, PlaceError> {
        let (Some(root), Some(place)) = (ids.first().copied(), ids.last().copied()) else {
            return Err(PlaceError::EmptyPath);
        };
        for (at, id) in ids.iter().enumerate() {
            if ids.iter().skip(at + 1).any(|later| later == id) {
                return Err(PlaceError::RepeatedInPath { place: *id });
            }
        }
        Ok(Self { root, place, ids })
    }
}

impl PlacePath {
    /// The path of the root itself.
    pub fn of_root(root: Uuid) -> Self {
        Self {
            root,
            place: root,
            ids: vec![root],
        }
    }

    pub fn root(&self) -> Uuid {
        self.root
    }

    /// The place itself, the last one on the path.
    pub fn place(&self) -> Uuid {
        self.place
    }

    pub fn is_root(&self) -> bool {
        self.root == self.place
    }

    pub fn ids(&self) -> &[Uuid] {
        &self.ids
    }

    /// `other` is this very place or stands below it.
    pub fn contains(&self, other: &Self) -> bool {
        other.ids.starts_with(&self.ids)
    }

    /// This path after `moved` went under `parent`. Paths outside `moved` stay as they are.
    pub(super) fn after_move(&self, moved: &Self, parent: &Self) -> Self {
        if !moved.contains(self) {
            return self.clone();
        }
        let kept = self.ids.iter().skip(moved.ids.len() - 1);
        Self {
            root: parent.root,
            place: self.place,
            ids: parent.ids.iter().chain(kept).copied().collect(),
        }
    }
}

/// A place as the storage returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceRow {
    pub path: PlacePath,
    pub status: PlaceStatus,
}

/// Places of one organization with their state.
///
/// For one question it is enough to load the place and everything above it. A place whose
/// parent did not come is an error, so nobody can overlook a suspended branch above.
#[derive(Debug, Clone, Default)]
pub struct PlaceTree {
    places: HashMap<Uuid, KnownPlace>,
}

#[derive(Debug, Clone)]
pub(super) struct KnownPlace {
    pub(super) path: PlacePath,
    /// The topmost place that closes this one.
    pub(super) closed_by: Option<Uuid>,
}

impl PlaceTree {
    /// Rows may come in any order. No rows make an empty tree, in which no place is found.
    pub fn new(mut rows: Vec<PlaceRow>) -> Result<Self, PlaceError> {
        rows.sort_by_key(|row| row.path.ids.len());
        let mut places: HashMap<Uuid, KnownPlace> = HashMap::with_capacity(rows.len());
        let mut first_root = None;
        for PlaceRow { path, status } in rows {
            let place = path.place;
            let first = *first_root.get_or_insert(path.root);
            if first != path.root {
                return Err(PlaceError::TwoRoots {
                    first,
                    second: path.root,
                });
            }
            let mut closed_by = None;
            if let Some((_, above)) = path.ids.split_last()
                && let Some(parent) = above.last()
            {
                closed_by = places
                    .get(parent)
                    .filter(|known| known.path.ids == above)
                    .ok_or(PlaceError::ParentMissing { place })?
                    .closed_by;
            }
            if status != PlaceStatus::Active {
                closed_by = closed_by.or(Some(place));
            }
            if places
                .insert(place, KnownPlace { path, closed_by })
                .is_some()
            {
                return Err(PlaceError::Duplicate { place });
            }
        }
        Ok(Self { places })
    }

    /// The way down to a place of this tree.
    pub fn path_of(&self, place: Uuid) -> Option<&PlacePath> {
        self.find(place).map(|known| &known.path)
    }

    /// The topmost suspended or unrecognized place closing `place`, if any.
    pub fn closed_by(&self, place: Uuid) -> Option<Uuid> {
        self.find(place).and_then(|known| known.closed_by)
    }

    pub(super) fn find(&self, place: Uuid) -> Option<&KnownPlace> {
        self.places.get(&place)
    }

    pub(super) fn all(&self) -> impl Iterator<Item = &KnownPlace> {
        self.places.values()
    }
}
