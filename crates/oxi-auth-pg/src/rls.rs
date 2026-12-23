//! Row isolation as data: names, the rule a project brings, and the statements built from both.

use oxi_auth_core::{AuthError, AuthResult};

use crate::schema::{Rights, Rows, Table};

/// Longest identifier PostgreSQL keeps without cutting it.
const MAX_IDENTIFIER_BYTES: usize = 63;

const TENANT_POLICY: &str = "tenant_isolation";
const IDENTITY_POLICY: &str = "identity_scope";
const FUNCTION_POLICY: &str = "function_scope";

/// Schema that holds one copy of the module, for example `auth_reader` or `auth_staff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaName(String);

impl SchemaName {
    pub fn new(name: impl Into<String>) -> AuthResult<Self> {
        let name = checked_identifier("schema", name.into())?;
        if name == "public" || name == "information_schema" || name.starts_with("pg_") {
            return Err(AuthError::InvalidConfig(format!(
                "schema '{name}' is shared or reserved; the module needs its own"
            )));
        }
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Full name of a table, for statements that do not rely on the search path.
    pub(crate) fn table(&self, name: &str) -> String {
        format!("{}.{}", quoted(&self.0), quoted(name))
    }

    /// Temporary tables come last on purpose: PostgreSQL searches them first unless they are
    /// named, and a temporary table called like ours would then replace it.
    pub(crate) fn search_path(&self) -> String {
        format!("{}, pg_temp", quoted(&self.0))
    }
}

/// How rows of different organizations are kept apart. It is data: a project fills it in and
/// writes no code.
///
/// Both roles exist before the first migration, have no right to log in, and belong to one schema
/// only. [`IsolationRule::role_statements`] prints the statements that create them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationRule {
    tenant_role: String,
    identity_role: String,
    setting: String,
    condition: Option<&'static str>,
}

impl IsolationRule {
    /// The organization is read from `app.tenant_id` unless [`Self::with_setting`] changes it.
    pub fn new(
        tenant_role: impl Into<String>,
        identity_role: impl Into<String>,
    ) -> AuthResult<Self> {
        let tenant_role = checked_role(tenant_role.into())?;
        let identity_role = checked_role(identity_role.into())?;
        if tenant_role == identity_role {
            return Err(AuthError::InvalidConfig(format!(
                "tenant and identity modes share the role '{tenant_role}'"
            )));
        }
        Ok(Self {
            tenant_role,
            identity_role,
            setting: "app.tenant_id".to_owned(),
            condition: None,
        })
    }

    /// Name of the setting that carries the current organization, for example `app.site_id`.
    pub fn with_setting(mut self, setting: impl Into<String>) -> AuthResult<Self> {
        let setting = setting.into();
        let parts: Vec<&str> = setting.split('.').collect();
        if parts.len() < 2 || !parts.iter().all(|part| is_identifier(part)) {
            return Err(AuthError::InvalidConfig(format!(
                "invalid setting name '{setting}'; expected something like app.tenant_id"
            )));
        }
        self.setting = setting;
        Ok(self)
    }

    /// Extra condition of the project, one boolean subquery such as
    /// `(SELECT sites.session_allowed())`. It is added with `AND`, so it only narrows what a
    /// tenant transaction sees.
    ///
    /// The text becomes part of a row rule and is run as SQL. It comes from the source code of the
    /// project and never from a configuration file, an environment variable, or a request, which
    /// is why the type is `&'static str`.
    ///
    /// PostgreSQL evaluates the subquery once per statement. It cannot refer to the row: a
    /// function called for every row made a query 10 000 times slower. [`crate::migrate`] lets the
    /// database confirm both before it installs the rule.
    pub fn with_condition(mut self, condition: &'static str) -> AuthResult<Self> {
        let condition = condition.trim();
        let inner = condition
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
            .map(str::trim_start);
        let is_select = inner
            .and_then(|inner| inner.get(..6))
            .is_some_and(|word| word.eq_ignore_ascii_case("select"));
        // A comment would swallow whatever the rule puts after the condition.
        if !is_select || condition.contains("--") || condition.contains("/*") {
            return Err(AuthError::InvalidConfig(
                "a row condition is one subquery without comments: (SELECT ...)".to_owned(),
            ));
        }
        self.condition = Some(condition);
        Ok(self)
    }

    #[must_use]
    pub fn tenant_role(&self) -> &str {
        &self.tenant_role
    }

    #[must_use]
    pub fn identity_role(&self) -> &str {
        &self.identity_role
    }

    #[must_use]
    pub fn setting(&self) -> &str {
        &self.setting
    }

    pub(crate) const fn condition(&self) -> Option<&'static str> {
        self.condition
    }

    /// Statements that create both roles and let the logins switch to them. Creating roles needs a
    /// right the migrator of a project should not have, so the module prints them and does not run
    /// them. The logins already exist; pass the same name twice for a shared login.
    pub fn role_statements(&self, tenant_login: &str, identity_login: &str) -> String {
        let mut lines = Vec::new();
        for role in [&self.tenant_role, &self.identity_role] {
            lines.push(format!(
                "CREATE ROLE {} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;",
                quoted(role)
            ));
        }
        for (role, login) in [
            (&self.tenant_role, tenant_login),
            (&self.identity_role, identity_login),
        ] {
            lines.push(format!(
                "GRANT {} TO {} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;",
                quoted(role),
                quoted(login)
            ));
        }
        lines.push(String::new());
        lines.join("\n")
    }

    /// Row rules of a table that belongs to `owner`.
    pub(crate) fn policies(&self, table: &Table, owner: &str) -> Vec<Policy> {
        let tenant = format!(
            "NULLIF(current_setting('{}', true), '')::uuid",
            self.setting
        );
        let own_rows = match table.rows {
            Rows::Release => return Vec::new(),
            Rows::Own => format!("tenant_id = {tenant}"),
            Rows::Related(condition) => format!("({})", condition.replace("{tenant}", &tenant)),
        };
        let mut policies = Vec::new();
        if table.tenant != Rights::None {
            policies.push(Policy {
                name: TENANT_POLICY,
                role: self.tenant_role.clone(),
                using: match self.condition {
                    Some(condition) => format!("{own_rows} AND {condition}"),
                    None => own_rows,
                },
            });
        }
        if table.identity != Rights::None {
            policies.push(Policy {
                name: IDENTITY_POLICY,
                role: self.identity_role.clone(),
                using: "true".to_owned(),
            });
        }
        if table.helped {
            policies.push(Policy {
                name: FUNCTION_POLICY,
                role: owner.to_owned(),
                using: "true".to_owned(),
            });
        }
        policies
    }
}

/// A row rule for one role. `USING` alone also checks inserted and changed rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    pub name: &'static str,
    pub role: String,
    pub using: String,
}

pub(crate) fn quoted(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn checked_role(name: String) -> AuthResult<String> {
    let name = checked_identifier("role", name)?;
    // `none` switches the role off, `public` is everybody, and `pg_` belongs to the server.
    if name == "none" || name == "public" || name.starts_with("pg_") {
        return Err(AuthError::InvalidConfig(format!(
            "role name '{name}' is reserved by PostgreSQL"
        )));
    }
    Ok(name)
}

fn checked_identifier(what: &str, name: String) -> AuthResult<String> {
    if !is_identifier(&name) {
        return Err(AuthError::InvalidConfig(format!(
            "invalid {what} name '{name}'; use a-z, 0-9 and _, at most {MAX_IDENTIFIER_BYTES} characters"
        )));
    }
    Ok(name)
}

fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= MAX_IDENTIFIER_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_restricted() {
        assert!(SchemaName::new("auth_reader").is_ok());
        for bad in [
            "",
            "public",
            "pg_auth",
            "information_schema",
            "Auth",
            "a-b",
            "1a",
            "a\"b",
        ] {
            assert!(SchemaName::new(bad).is_err(), "{bad:?}");
        }
        assert!(SchemaName::new("a".repeat(64)).is_err());
        for bad in ["none", "public", "pg_read_all_data", "a b"] {
            assert!(IsolationRule::new(bad, "auth_identity").is_err(), "{bad:?}");
        }
        assert!(IsolationRule::new("same", "same").is_err());
    }

    #[test]
    fn setting_needs_a_namespace() {
        let rule = || IsolationRule::new("t", "i").unwrap();
        assert_eq!(rule().setting(), "app.tenant_id");
        assert!(rule().with_setting("app.site_id").is_ok());
        for bad in ["role", "app.", "app.site_id', true) OR true --", "App.site"] {
            assert!(rule().with_setting(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn condition_is_one_subquery() {
        let rule = || IsolationRule::new("t", "i").unwrap();
        assert!(rule().with_condition(" ( select sites.ok() ) ").is_ok());
        for bad in [
            "",
            "true",
            "sites.ok(tenant_id)",
            "()",
            "(sites.ok())",
            "(SELECT true",
            "(SELECT true) -- )",
        ] {
            assert!(rule().with_condition(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn role_statements_never_mention_a_password() {
        let text = IsolationRule::new("auth_tenant", "auth_identity")
            .unwrap()
            .role_statements("app", "app\"x");
        assert_eq!(
            text,
            "CREATE ROLE \"auth_tenant\" NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;\n\
             CREATE ROLE \"auth_identity\" NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;\n\
             GRANT \"auth_tenant\" TO \"app\" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n\
             GRANT \"auth_identity\" TO \"app\"\"x\" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n"
        );
    }
}
