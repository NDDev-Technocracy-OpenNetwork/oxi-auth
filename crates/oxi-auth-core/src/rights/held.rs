//! What the storage reads to answer questions about one person or service.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::access::Access;
use super::calc::{Question, Rights};
use super::catalog::PermissionCatalog;
use super::place::PlaceTree;
use super::rows::MemberRows;

/// Rows of one person or service, and the places somebody asks about, read at one moment.
#[derive(Debug, Clone)]
pub struct HeldRights {
    pub rows: MemberRows,
    /// `None` for a service and for somebody who has never been a member.
    pub membership_id: Option<Uuid>,
    /// The places that were asked about and everything above them. A place of another organization
    /// is not here, just as one that does not exist.
    pub places: PlaceTree,
    /// Rows that had ended by this moment were not read, so every question is about it.
    pub at: DateTime<Utc>,
}

impl HeldRights {
    pub fn rights<'a>(&'a self, catalog: &'a PermissionCatalog) -> Rights<'a> {
        Rights::of_member(catalog, &self.rows, self.at)
    }

    pub fn check(&self, catalog: &PermissionCatalog, question: Question<'_>) -> Access {
        self.rights(catalog).check(&self.places, question)
    }
}
