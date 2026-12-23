//! Roles a project gives every organization to begin with.

use std::collections::BTreeSet;

use serde::Deserialize;

use super::catalog::{CatalogError, PermissionCatalog};
use super::set::MAX_PERMISSIONS;

/// A role of the project. Every organization gets a copy of its own and may change it.
///
/// A copy nobody has changed by hand follows the next version of the template. One that was
/// changed stays as the organization wants it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleTemplate {
    /// Never shown to people and never changed, for example `editor`.
    pub code: String,
    pub name: String,
    pub permissions: Vec<String>,
    /// Starts at one and grows with every change of the name or the permissions.
    pub version: u32,
}

impl PermissionCatalog {
    /// The roles every organization begins with.
    pub fn with_templates(mut self, templates: Vec<RoleTemplate>) -> Result<Self, CatalogError> {
        let mut codes = BTreeSet::new();
        // Every organization has the role of its owner already.
        let mut names = BTreeSet::from(["owner".to_owned()]);
        for template in &templates {
            let wrong = |problem: &str| CatalogError::Template {
                code: template.code.clone(),
                problem: problem.to_owned(),
            };
            if template.code.trim().is_empty() || !codes.insert(&template.code) {
                return Err(wrong("the code is empty or taken"));
            }
            let name = template.name.trim();
            if name.is_empty() || name.chars().count() > 100 || !names.insert(name.to_lowercase()) {
                return Err(wrong(
                    "the name is empty, longer than 100 characters, or taken",
                ));
            }
            if template.version == 0 {
                return Err(wrong("versions start at one"));
            }
            if template.permissions.len() > MAX_PERMISSIONS {
                return Err(wrong(&format!(
                    "a template may list at most {MAX_PERMISSIONS} permissions"
                )));
            }
            let mut seen = BTreeSet::new();
            for code in &template.permissions {
                if !seen.insert(code.as_str()) {
                    return Err(wrong(&format!("duplicate permission: {code}")));
                }
            }
            let unknown = self.unknown(&template.permissions);
            if !unknown.is_empty() {
                return Err(wrong(&format!(
                    "retired or unknown permissions: {}",
                    unknown.join(", ")
                )));
            }
        }
        self.templates = templates;
        Ok(self)
    }

    pub fn templates(&self) -> &[RoleTemplate] {
        &self.templates
    }
}
