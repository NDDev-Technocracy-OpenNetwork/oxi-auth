//! What earlier releases have promised about their permissions.
//!
//! Two releases work on one database at once and read the same roles. A permission that means one
//! thing to one of them and another thing to the other would open what was denied, so its scope
//! and everything that comes with it are fixed when it is first released.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::catalog::{PermissionCatalog, Scope};
use super::set::PermissionSet;

/// A permission as it was recorded when it was first released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedPermission {
    pub code: String,
    /// See [`Scope::as_str`]. A later release may know a scope this one does not.
    pub scope: String,
    /// Everything that comes with it, however many steps away.
    pub implies: BTreeSet<String>,
}

/// How a catalog contradicts what has been released.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CatalogConflict {
    #[error("permission {code} was released with the scope {released} and is now {now}")]
    Scope {
        code: String,
        released: String,
        now: &'static str,
    },
    #[error(
        "permission {code} was released with {released:?} coming with it, and now it is {now:?}"
    )]
    Implies {
        code: String,
        released: BTreeSet<String>,
        now: BTreeSet<String>,
    },
}

impl PermissionCatalog {
    /// Every permission of this catalog as it is recorded.
    pub fn as_released(&self) -> Vec<ReleasedPermission> {
        self.codes()
            .iter()
            .map(|code| ReleasedPermission {
                code: code.clone(),
                scope: self.scope_of(code).as_str().to_owned(),
                implies: self.comes_with(code),
            })
            .collect()
    }

    /// Where this catalog contradicts the released permissions. Not empty: this release must not
    /// work on this database, another meaning needs another code.
    ///
    /// Codes this catalog does not have are none of its business: a newer release has them.
    pub fn conflicts(&self, released: &[ReleasedPermission]) -> Vec<CatalogConflict> {
        let mut conflicts = Vec::new();
        for known in released {
            if self.position(&known.code).is_none() {
                continue;
            }
            let scope = self.scope_of(&known.code).as_str();
            if scope != known.scope {
                conflicts.push(CatalogConflict::Scope {
                    code: known.code.clone(),
                    released: known.scope.clone(),
                    now: scope,
                });
            }
            // A retired permission gives nothing any more, so it may stop coming with another one.
            let now = self.comes_with(&known.code);
            let lost = known.implies.difference(&now);
            if !now.is_subset(&known.implies) || lost.into_iter().any(|code| !self.is_retired(code))
            {
                conflicts.push(CatalogConflict::Implies {
                    code: known.code.clone(),
                    released: known.implies.clone(),
                    now,
                });
            }
        }
        conflicts
    }

    /// Released codes this catalog neither describes nor names as retired. Either a newer release
    /// has them, or they were forgotten: then no role that contains one can be handed out.
    pub fn unmentioned(&self, released: &[ReleasedPermission]) -> Vec<String> {
        released
            .iter()
            .map(|known| &known.code)
            .filter(|code| self.position(code).is_none() && !self.is_retired(code))
            .cloned()
            .collect()
    }

    /// The same for two catalogs with the same codes and the same retired codes.
    pub fn fingerprint(&self) -> String {
        let described = self.codes().iter().map(|code| format!("{code}\n"));
        let retired = self.retired().map(|code| format!("-{code}\n"));
        let lines: BTreeSet<String> = described.chain(retired).collect();
        let mut digest = Sha256::new();
        for line in &lines {
            digest.update(line);
        }
        hex::encode(digest.finalize())
    }

    /// Carry forward what personal denies of retired permissions used to close in earlier releases.
    ///
    /// Retiring an intermediate permission removes it from active grants, but an existing personal
    /// deny on it must keep closing every active permission that previously implied it (and
    /// anything that now implies those).
    #[must_use]
    pub fn with_released(&self, released: &[ReleasedPermission]) -> Self {
        let mut catalog = self.clone();
        if catalog.retired.is_empty() {
            return catalog;
        }
        let scope_of = |code: &str| {
            released
                .iter()
                .find(|known| known.code == code)
                .is_some_and(|known| known.scope == Scope::Organization.as_str())
        };
        for retired in &catalog.retired {
            let mut closes = PermissionSet::default();
            for known in released {
                if known.implies.contains(retired)
                    && let Some(pos) = catalog.position(&known.code)
                    && let Some(set) = catalog.closes.get(pos)
                {
                    closes = closes.or(*set);
                }
            }
            catalog
                .retired_closes
                .insert(retired.clone(), (closes, scope_of(retired)));
        }
        catalog
    }

    fn scope_of(&self, code: &str) -> Scope {
        if self.is_organization_wide(code) {
            Scope::Organization
        } else {
            Scope::Place
        }
    }

    fn comes_with(&self, code: &str) -> BTreeSet<String> {
        let (set, _) = self.expand(&[code.to_owned()]);
        let mut codes: BTreeSet<String> = self.codes_of(set).into_iter().collect();
        codes.remove(code);
        codes
    }
}
