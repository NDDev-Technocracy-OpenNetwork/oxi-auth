//! What a merge takes away: the person should see it before they agree.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::authority::working;
use super::change::{MembershipState, SharedOrganization};
use super::flat::Flat;
use super::refusal::RefusalCause;
use crate::rights::{
    MemberRows, PermissionCatalog, PlaceError, PlacePath, PlaceRow, PlaceStatus, PlaceTree, Rights,
};

/// Permissions one of the records had at a place and the joined one will not have: a deny of the
/// other record closes them. The person should see it before they agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Narrowed {
    pub record: Uuid,
    pub organization: Uuid,
    /// Also below this place, unless a lower place is listed with another set.
    pub place: Uuid,
    pub permissions: Vec<String>,
}

/// Compares every record with the result, place by place, as if people and places worked.
pub(super) fn narrowed(
    catalog: &PermissionCatalog,
    before: &Flat,
    results: &BTreeMap<Uuid, MemberRows>,
    shared: &[SharedOrganization],
    records: [Uuid; 2],
    now: DateTime<Utc>,
) -> Result<Vec<Narrowed>, RefusalCause> {
    let mut narrowed = Vec::new();
    for record in records {
        let was = before.organizations_of(record);
        for SharedOrganization { organization, .. } in shared {
            let (Some(old), Some(new)) = (was.get(organization), results.get(organization)) else {
                continue;
            };
            // An ended membership gave nothing, so nothing is lost.
            if MembershipState::of(old.membership) == Some(MembershipState::Ended) {
                continue;
            }
            let (old, new) = (working(old), working(new));
            let tree = places_of(&[&old, &new]).map_err(|_| RefusalCause::BrokenRows { record })?;
            let (had, has) = (
                Rights::of_member(catalog, &old, now),
                Rights::of_member(catalog, &new, now),
            );
            let mut lost_at: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
            for path in tree.1 {
                let place = path.place();
                let kept: BTreeSet<String> =
                    has.permissions_at(&tree.0, place).into_iter().collect();
                let mut lost = had.permissions_at(&tree.0, place);
                lost.retain(|permission| !kept.contains(permission));
                let above = path.ids().iter().rev().skip(1);
                let same_above = above
                    .filter_map(|id| lost_at.get(id))
                    .next()
                    .map_or(lost.is_empty(), |above| *above == lost);
                if !same_above {
                    narrowed.push(Narrowed {
                        record,
                        organization: *organization,
                        place,
                        permissions: lost.clone(),
                    });
                }
                lost_at.insert(place, lost);
            }
        }
    }
    Ok(narrowed)
}

/// The places where some row stands and everything above them, the upper ones first.
fn places_of(people: &[&MemberRows]) -> Result<(PlaceTree, Vec<PlacePath>), PlaceError> {
    let mut paths: BTreeMap<(usize, Uuid), PlacePath> = BTreeMap::new();
    for rows in people {
        let root = PlacePath::of_root(rows.root);
        let standing = rows.assignments.iter().map(|row| &row.place);
        let standing = standing.chain(rows.personal.iter().map(|row| &row.place));
        for path in standing.chain([&root]) {
            for depth in 1..=path.ids().len() {
                let ids: Vec<Uuid> = path.ids().iter().take(depth).copied().collect();
                let part = PlacePath::try_from(ids)?;
                paths.insert((depth, part.place()), part);
            }
        }
    }
    let rows = paths.values().map(|path| PlaceRow {
        path: path.clone(),
        status: PlaceStatus::Active,
    });
    let tree = PlaceTree::new(rows.collect())?;
    Ok((tree, paths.into_values().collect()))
}
