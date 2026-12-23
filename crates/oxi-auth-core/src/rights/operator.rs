//! The answer for Operator.

use uuid::Uuid;

use super::access::{Access, Denial, DenialCause, Source};
use super::place::PlaceTree;

/// Allows Operator everything at every place there is.
///
/// Closed places, confirmations, unknown permissions and rules of the project about a subject do
/// not stop it: with this role broken things are repaired. `key` comes from
/// [`crate::access_key::Caller::Operator`], which nobody gets outside the local operator door.
pub fn check_operator(tree: &PlaceTree, place: Uuid, key: Uuid) -> Access {
    match tree.find(place) {
        Some(_) => Access::Allowed(Source::Operator { key }),
        None => Access::Denied(Denial(DenialCause::UnknownPlace { place })),
    }
}
