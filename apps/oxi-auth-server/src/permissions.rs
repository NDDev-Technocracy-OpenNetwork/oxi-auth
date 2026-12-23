//! The permissions of a project, for a server that runs on its own.

use std::path::Path;

use oxi_auth_core::rights::{PermissionCatalog, PermissionSpec, RoleTemplate};
use serde::Deserialize;

use crate::config_file;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionsFile {
    permissions: Vec<PermissionSpec>,
    /// Codes of earlier releases that give nothing any more.
    #[serde(default)]
    retired: Vec<String>,
    /// Roles every organization begins with.
    #[serde(default)]
    roles: Vec<RoleTemplate>,
}

/// Without a file the project has only the permissions of the module.
pub fn load(path: Option<&Path>) -> Result<PermissionCatalog, String> {
    let (permissions, retired, roles) = match path {
        Some(path) => {
            let file: PermissionsFile = config_file::read(path)?;
            (file.permissions, file.retired, file.roles)
        }
        None => Default::default(),
    };
    let catalog = PermissionCatalog::of_project(permissions, retired)
        .and_then(|catalog| catalog.with_templates(roles));
    catalog.map_err(|err| match path {
        Some(path) => format!("invalid {}: {err}", path.display()),
        None => err.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded(content: &str) -> Result<PermissionCatalog, String> {
        let path = std::env::temp_dir().join(format!("{}.json", uuid::Uuid::now_v7()));
        std::fs::write(&path, content).unwrap();
        let catalog = load(Some(&path));
        std::fs::remove_file(&path).unwrap();
        catalog
    }

    #[test]
    fn the_file_describes_permissions_and_retired_codes() {
        let catalog = loaded(
            r#"{
                "permissions": [
                    { "code": "cases.view", "scope": "place", "performers": ["person", "agent"] },
                    {
                        "code": "cases.approve",
                        "scope": "place",
                        "implies": ["cases.view"],
                        "confirmation": "person",
                        "performers": ["person"]
                    }
                ],
                "retired": ["cases.print"],
                "roles": [
                    { "code": "editor", "name": "Editor", "permissions": ["cases.approve"], "version": 1 }
                ]
            }"#,
        )
        .unwrap();
        let known = catalog.as_released();
        let approve = known.iter().find(|known| known.code == "cases.approve");
        assert!(approve.unwrap().implies.contains("cases.view"));
        assert!(known.iter().any(|known| known.code == "auth.roles.edit"));
        assert_eq!(
            catalog.unknown([&"cases.print".to_owned()]),
            ["cases.print"]
        );
        assert_eq!(catalog.templates()[0].code, "editor");
        assert!(!load(None).unwrap().as_released().is_empty());
    }

    #[test]
    fn a_mistake_in_the_file_is_named() {
        for (content, named) in [
            (r#"{ "permissions": [], "role": [] }"#, "unknown field"),
            (
                r#"{ "permissions": [], "roles": [{ "code": "a", "name": "A", "permissions": ["x"], "version": 1 }] }"#,
                "role template a: retired or unknown permissions: x",
            ),
            (r#"{ "retired": [] }"#, "permissions"),
            (
                r#"{ "permissions": [{ "code": "a", "scope": "planet", "performers": ["person"] }] }"#,
                "permissions[0].scope",
            ),
            (
                r#"{ "permissions": [{ "code": "a", "scope": "place", "performers": [] }] }"#,
                "permission a may be used by nobody",
            ),
            (r#"{ "permissions": [], "retired": ["auth.x"] }"#, "auth."),
        ] {
            let err = loaded(content).unwrap_err();
            assert!(err.contains(named), "{content}: {err}");
        }
    }
}
