//! The permissions a project brings, checked once at start.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::module::{MODULE_PREFIX, module_permissions};
use super::set::{MAX_PERMISSIONS, PermissionSet};
use super::templates::RoleTemplate;

/// Where a granted permission works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// At the place of the grant and below it.
    Place,
    /// Everywhere in the organization, wherever the grant stands.
    Organization,
}

impl Scope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Place => "place",
            Self::Organization => "organization",
        }
    }
}

/// Who performs an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Performer {
    Person,
    Service,
    /// Acts for a person within a delegation.
    Agent,
}

/// Whether a permission demands that a person has just confirmed who they are.
/// A service has nobody to ask: naming it among the performers is the whole decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationRule {
    #[default]
    NotNeeded,
    /// A person confirms every use. An agent may not hold such a permission.
    Person,
    /// A person confirms every use of their own and, once, the delegation to an agent.
    PersonOrDelegation,
}

/// One permission as the project describes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionSpec {
    pub code: String,
    pub scope: Scope,
    /// Permissions that come together with this one.
    #[serde(default)]
    pub implies: Vec<String>,
    #[serde(default)]
    pub confirmation: ConfirmationRule,
    /// Who may use the permission. Handing it to others is not limited by this.
    pub performers: Vec<Performer>,
}

/// Why a catalog cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CatalogError {
    #[error("the catalog holds {count} permissions, the limit is {MAX_PERMISSIONS}")]
    TooMany { count: usize },
    #[error(
        "permission code {code:?} must be lowercase ASCII letters, digits, '.', ':', '_' or '-'"
    )]
    BadCode { code: String },
    #[error("permission {code} is described twice")]
    Duplicate { code: String },
    #[error("permission {code} implies {implied}, which is not in the catalog")]
    UnknownImplied { code: String, implied: String },
    #[error("permissions imply each other in a circle: {}", .codes.join(" -> "))]
    Circle { codes: Vec<String> },
    #[error(
        "permission {code} works everywhere and cannot imply {implied}, which works at a place"
    )]
    OrganizationImpliesPlace { code: String, implied: String },
    #[error("permission {code} may be used by nobody")]
    NoPerformers { code: String },
    #[error(
        "permission {code} needs a confirmation: allow an agent by naming the delegation in its confirmation rule"
    )]
    AgentNotNamed { code: String },
    #[error("permission {code} names a confirmed delegation but may not be used by an agent")]
    DelegationWithoutAgent { code: String },
    #[error("permission {code} is described and retired at once")]
    RetiredInUse { code: String },
    #[error("permission {code}: the prefix `{MODULE_PREFIX}` belongs to the module")]
    Reserved { code: String },
    #[error("role template {code}: {problem}")]
    Template { code: String, problem: String },
}

/// The checked catalog of one project.
#[derive(Debug, Clone)]
pub struct PermissionCatalog {
    codes: Vec<String>,
    positions: HashMap<String, usize>,
    /// Known by name only: they give nothing and do not spoil a role they still stand in.
    pub(super) retired: BTreeSet<String>,
    /// The permission and everything that comes with it.
    gives: Vec<PermissionSet>,
    /// The permission and everything it comes with: what its deny closes.
    pub(super) closes: Vec<PermissionSet>,
    /// What a personal deny of a retired permission still closes, and whether that retired
    /// permission was organization-wide. Populated from released history via [`Self::with_released`].
    pub(super) retired_closes: HashMap<String, (PermissionSet, bool)>,
    all: PermissionSet,
    organization_wide: PermissionSet,
    confirmed: PermissionSet,
    for_person: PermissionSet,
    for_service: PermissionSet,
    for_agent: PermissionSet,
    pub(super) templates: Vec<RoleTemplate>,
}

impl PermissionCatalog {
    /// The catalog a project works with: its own permissions, those of the module, and the codes
    /// it has given up.
    ///
    /// A code of an earlier release never just disappears from the list. It would turn into an
    /// unknown one, and no role that still contains it could be handed out.
    pub fn of_project(
        mut specs: Vec<PermissionSpec>,
        retired: Vec<String>,
    ) -> Result<Self, CatalogError> {
        let mut own = specs.iter().map(|spec| &spec.code).chain(&retired);
        if let Some(code) = own.find(|code| code.starts_with(MODULE_PREFIX)) {
            return Err(CatalogError::Reserved { code: code.clone() });
        }
        specs.extend(module_permissions());
        Self::new(specs)?.with_retired(retired)
    }

    /// Only the permissions of the module, for a project whose people have no roles.
    pub fn module_only() -> Result<Self, CatalogError> {
        Self::of_project(Vec::new(), Vec::new())
    }

    fn with_retired(mut self, retired: Vec<String>) -> Result<Self, CatalogError> {
        for code in retired {
            check_code(&code)?;
            if self.positions.contains_key(&code) {
                return Err(CatalogError::RetiredInUse { code });
            }
            if self.retired.contains(&code) {
                return Err(CatalogError::Duplicate { code });
            }
            self.retired.insert(code);
        }
        Ok(self)
    }

    pub fn new(specs: Vec<PermissionSpec>) -> Result<Self, CatalogError> {
        if specs.len() > MAX_PERMISSIONS {
            return Err(CatalogError::TooMany { count: specs.len() });
        }
        let mut positions = HashMap::with_capacity(specs.len());
        for (position, spec) in specs.iter().enumerate() {
            check_spec(spec)?;
            if positions.insert(spec.code.clone(), position).is_some() {
                return Err(CatalogError::Duplicate {
                    code: spec.code.clone(),
                });
            }
        }
        let implied = implied_positions(&specs, &positions)?;
        let gives = close(&specs, &implied)?;
        let closes = (0..specs.len())
            .map(|denied| pick(&gives, |given| given.has(denied)))
            .collect();
        Ok(Self {
            gives,
            closes,
            all: pick(&specs, |_| true),
            organization_wide: pick(&specs, |spec| spec.scope == Scope::Organization),
            confirmed: pick(&specs, |spec| {
                spec.confirmation != ConfirmationRule::NotNeeded
            }),
            for_person: pick(&specs, |spec| spec.performers.contains(&Performer::Person)),
            for_service: pick(&specs, |spec| spec.performers.contains(&Performer::Service)),
            for_agent: pick(&specs, |spec| spec.performers.contains(&Performer::Agent)),
            positions,
            retired: BTreeSet::new(),
            retired_closes: HashMap::new(),
            templates: Vec::new(),
            codes: specs.into_iter().map(|spec| spec.code).collect(),
        })
    }

    /// What a person must freshly confirm before delegating `permissions` to an agent.
    /// Empty means that no confirmation is needed. A code this version does not know is always listed.
    pub fn delegation_confirmations(&self, permissions: &[String]) -> Vec<String> {
        let (set, unknown) = self.expand(permissions);
        let mut codes = self.codes_of(set.and(self.confirmed).and(self.for_agent));
        codes.extend(unknown);
        codes
    }

    /// Which of the codes cannot be given anew: retired ones and those this version does not know.
    /// A role that already contains a retired one may still be handed out.
    pub fn unknown<'c>(&self, codes: impl IntoIterator<Item = &'c String>) -> Vec<String> {
        let unknown = codes
            .into_iter()
            .filter(|code| self.position(code).is_none());
        unknown.cloned().collect()
    }

    pub(super) fn codes(&self) -> &[String] {
        &self.codes
    }

    pub(super) fn retired(&self) -> impl Iterator<Item = &String> {
        self.retired.iter()
    }

    pub(super) fn is_retired(&self, code: &str) -> bool {
        self.retired.contains(code)
    }

    pub(super) fn position(&self, code: &str) -> Option<usize> {
        self.positions.get(code).copied()
    }

    /// The permissions with everything that comes with them, and the codes this version does not
    /// know. A retired one is in neither.
    pub(super) fn expand(&self, codes: &[String]) -> (PermissionSet, Vec<String>) {
        let mut set = PermissionSet::default();
        let mut unknown = Vec::new();
        for code in codes {
            match self.position(code).and_then(|at| self.gives.get(at)) {
                Some(given) => set = set.or(*given),
                None if self.is_retired(code) => {}
                None => unknown.push(code.clone()),
            }
        }
        (set, unknown)
    }

    /// What a deny of `code` closes; `None` for a code this version does not know.
    pub(super) fn closed_by(&self, code: &str) -> Option<PermissionSet> {
        if self.is_retired(code) {
            return Some(
                self.retired_closes
                    .get(code)
                    .map_or_else(PermissionSet::default, |(set, _)| *set),
            );
        }
        self.closes.get(self.position(code)?).copied()
    }

    pub(super) fn codes_of(&self, set: PermissionSet) -> Vec<String> {
        set.positions()
            .filter_map(|position| self.codes.get(position).cloned())
            .collect()
    }

    pub fn is_organization_wide(&self, code: &str) -> bool {
        if self.is_retired(code) {
            return self.retired_closes.get(code).is_some_and(|(_, wide)| *wide);
        }
        self.position(code)
            .is_some_and(|position| self.organization_wide.has(position))
    }

    pub(super) fn needs_confirmation(&self, position: usize) -> bool {
        self.confirmed.has(position)
    }

    pub(super) fn all(&self) -> PermissionSet {
        self.all
    }

    pub(super) fn organization_wide(&self) -> PermissionSet {
        self.organization_wide
    }

    pub(super) fn usable_by(&self, performer: Performer) -> PermissionSet {
        match performer {
            Performer::Person => self.for_person,
            Performer::Service => self.for_service,
            Performer::Agent => self.for_agent,
        }
    }
}

/// Matches `AuditCode`'s maximum byte length so every catalog permission fits in the audit log.
const MAX_PERMISSION_CODE_BYTES: usize = 100;

fn check_code(code: &str) -> Result<(), CatalogError> {
    let good = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".:_-".contains(c);
    if code.is_empty() || code.len() > MAX_PERMISSION_CODE_BYTES || !code.chars().all(good) {
        return Err(CatalogError::BadCode {
            code: code.to_owned(),
        });
    }
    Ok(())
}

fn check_spec(spec: &PermissionSpec) -> Result<(), CatalogError> {
    let code = || spec.code.clone();
    check_code(&spec.code)?;
    if spec.performers.is_empty() {
        return Err(CatalogError::NoPerformers { code: code() });
    }
    match (
        spec.confirmation,
        spec.performers.contains(&Performer::Agent),
    ) {
        (ConfirmationRule::Person, true) => Err(CatalogError::AgentNotNamed { code: code() }),
        (ConfirmationRule::PersonOrDelegation, false) => {
            Err(CatalogError::DelegationWithoutAgent { code: code() })
        }
        _ => Ok(()),
    }
}

fn implied_positions(
    specs: &[PermissionSpec],
    positions: &HashMap<String, usize>,
) -> Result<Vec<Vec<usize>>, CatalogError> {
    specs
        .iter()
        .map(|spec| {
            spec.implies
                .iter()
                .map(|implied| {
                    let known = positions
                        .get(implied)
                        .and_then(|position| Some((*position, specs.get(*position)?.scope)));
                    match known {
                        None => Err(CatalogError::UnknownImplied {
                            code: spec.code.clone(),
                            implied: implied.clone(),
                        }),
                        Some((_, Scope::Place)) if spec.scope == Scope::Organization => {
                            Err(CatalogError::OrganizationImpliesPlace {
                                code: spec.code.clone(),
                                implied: implied.clone(),
                            })
                        }
                        Some((position, _)) => Ok(position),
                    }
                })
                .collect()
        })
        .collect()
}

/// Everything that comes with each permission. Fails on a circle and names it.
fn close(
    specs: &[PermissionSpec],
    implied: &[Vec<usize>],
) -> Result<Vec<PermissionSet>, CatalogError> {
    let mut done: Vec<Option<PermissionSet>> = vec![None; specs.len()];
    for start in 0..specs.len() {
        // The way from `start` down to the permission in hand: (permission, how many implied are looked at).
        let mut way = vec![(start, 0_usize)];
        while let Some((current, seen)) = way.pop() {
            if done.get(current).copied().flatten().is_some() {
                continue;
            }
            let below = implied.get(current).map(Vec::as_slice).unwrap_or_default();
            if let Some(next) = below.get(seen).copied() {
                way.push((current, seen + 1));
                if let Some(from) = way.iter().position(|(on_way, _)| *on_way == next) {
                    let circle = way.iter().skip(from).map(|(on_way, _)| *on_way);
                    return Err(CatalogError::Circle {
                        codes: circle
                            .chain([next])
                            .filter_map(|position| Some(specs.get(position)?.code.clone()))
                            .collect(),
                    });
                }
                way.push((next, 0));
            } else {
                let mut set = PermissionSet::default();
                set.insert(current);
                for with in below {
                    set = set.or(done.get(*with).copied().flatten().unwrap_or_default());
                }
                if let Some(slot) = done.get_mut(current) {
                    *slot = Some(set);
                }
            }
        }
    }
    Ok(done.into_iter().flatten().collect())
}

/// Positions of the items that satisfy `keep`.
fn pick<T>(items: &[T], keep: impl Fn(&T) -> bool) -> PermissionSet {
    let mut set = PermissionSet::default();
    for (position, item) in items.iter().enumerate() {
        if keep(item) {
            set.insert(position);
        }
    }
    set
}
