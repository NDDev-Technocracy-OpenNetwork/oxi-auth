//! Database options of the server and its `migrate` command.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use oxi_auth_core::secret::SecretString;
use oxi_auth_pg::{AuthDb, AuthPools, IsolationRule, PgAuthStore, SchemaName};
use sqlx::postgres::{PgConnectOptions, PgSslMode};

use crate::permissions;

/// Which schema the server works with and how it reaches it.
#[derive(Args)]
pub struct DatabaseArgs {
    /// PostgreSQL 19 login for the tenant mode. It may switch to the tenant role and nothing else.
    #[arg(long, env = "OXI_AUTH_DATABASE_URL", hide_env_values = true)]
    database_url: Option<SecretString>,

    /// PostgreSQL 19 login for the identity mode: sign-in, recovery, keys.
    #[arg(long, env = "OXI_AUTH_IDENTITY_DATABASE_URL", hide_env_values = true)]
    identity_database_url: Option<SecretString>,

    /// Use the tenant login for the identity mode too. Weaker: SQL injected into a tenant
    /// transaction could then switch to the identity role.
    #[arg(
        long,
        env = "OXI_AUTH_SHARED_LOGIN",
        conflicts_with = "identity_database_url"
    )]
    shared_login: bool,

    /// Schema of this copy of the module.
    #[arg(long, env = "OXI_AUTH_SCHEMA", default_value = "oxi_auth")]
    schema: String,

    /// Database role of the tenant mode, `<schema>_tenant` unless given.
    #[arg(long, env = "OXI_AUTH_TENANT_ROLE")]
    tenant_role: Option<String>,

    /// Database role of the identity mode, `<schema>_identity` unless given.
    #[arg(long, env = "OXI_AUTH_IDENTITY_ROLE")]
    identity_role: Option<String>,

    /// PostgreSQL setting that carries the current organization.
    #[arg(long, env = "OXI_AUTH_TENANT_SETTING", default_value = "app.tenant_id")]
    tenant_setting: String,

    /// JSON file with the permissions of the project: `permissions`, a list with `code`, `scope`,
    /// `implies`, `confirmation`, and `performers`, and `retired`, a list of codes. `migrate` and
    /// the server need the same file.
    #[arg(long, env = "OXI_AUTH_PERMISSIONS_FILE")]
    permissions_file: Option<PathBuf>,
}

impl fmt::Debug for DatabaseArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseArgs")
            .field("shared_login", &self.shared_login)
            .field("schema", &self.schema)
            .field("tenant_role", &self.tenant_role)
            .field("identity_role", &self.identity_role)
            .field("tenant_setting", &self.tenant_setting)
            .field("permissions_file", &self.permissions_file)
            .finish_non_exhaustive()
    }
}

/// Options of `migrate`.
#[derive(Args, Debug)]
pub struct MigrateArgs {
    /// Login that owns the schema or may create it. The server itself never uses it.
    #[arg(
        long,
        env = "OXI_AUTH_MIGRATOR_DATABASE_URL",
        hide_env_values = true,
        required_unless_present = "print_roles"
    )]
    migrator_database_url: Option<SecretString>,

    /// How long to wait for another server that is migrating the same schema.
    #[arg(
        long,
        default_value_t = oxi_auth_pg::DEFAULT_LOCK_WAIT.as_secs(),
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    lock_wait_secs: u64,

    /// Keep entries of the audit log for this many months, 0 for good. Without the option the
    /// term stays as it is; a new database keeps everything.
    #[arg(long, env = "OXI_AUTH_AUDIT_KEEP_MONTHS")]
    audit_keep_months: Option<u32>,

    /// Print the SQL that creates both roles and exit. It contains no passwords, and the logins
    /// have to exist already.
    #[arg(long, requires = "tenant_login")]
    print_roles: bool,

    /// Name of the login behind --database-url, for --print-roles.
    #[arg(long)]
    tenant_login: Option<String>,

    /// Name of the login behind --identity-database-url, for --print-roles.
    #[arg(long)]
    identity_login: Option<String>,
}

impl DatabaseArgs {
    pub fn schema_name(&self) -> &str {
        &self.schema
    }

    /// Host or Unix socket path of `--database-url`, used by `oxi-auth-journal` to confirm that
    /// the erasure journal does not live at the same address as PostgreSQL.
    pub fn database_host(&self) -> Result<String, String> {
        let tenant_url = self
            .database_url
            .as_ref()
            .ok_or("refusing to start without OXI_AUTH_DATABASE_URL")?;
        let options = connect_options(tenant_url)?;
        if let Some(socket) = options.get_socket() {
            return Ok(socket.display().to_string());
        }
        Ok(options.get_host().to_owned())
    }

    fn target(&self) -> Result<(SchemaName, IsolationRule), String> {
        let role = |explicit: &Option<String>, mode: &str| {
            explicit
                .clone()
                .unwrap_or_else(|| format!("{}_{mode}", self.schema))
        };
        let schema = SchemaName::new(self.schema.as_str()).map_err(|e| e.to_string())?;
        let rule = IsolationRule::new(
            role(&self.tenant_role, "tenant"),
            role(&self.identity_role, "identity"),
        )
        .and_then(|rule| rule.with_setting(self.tenant_setting.as_str()))
        .map_err(|e| e.to_string())?;
        Ok((schema, rule))
    }

    /// Connect both modes and check roles, migrations, rights, row rules, and permissions.
    pub async fn connect(&self, max_connections: u32) -> Result<PgAuthStore, String> {
        let (schema, rule) = self.target()?;
        let catalog = permissions::load(self.permissions_file.as_deref())?;
        let tenant_url = self
            .database_url
            .as_ref()
            .ok_or("refusing to start without OXI_AUTH_DATABASE_URL")?;
        let pools = match &self.identity_database_url {
            Some(identity_url) => AuthPools::separate(
                &connect_options(tenant_url)?,
                max_connections,
                &connect_options(identity_url)?,
                max_connections / 2,
            ),
            None if self.shared_login => {
                AuthPools::shared_login(&connect_options(tenant_url)?, max_connections)
            }
            None => {
                return Err(
                    "refusing to start without OXI_AUTH_IDENTITY_DATABASE_URL; pass \
                     --shared-login to use one login for both modes"
                        .to_owned(),
                );
            }
        };
        AuthDb::connect(schema, rule, pools, Arc::new(catalog))
            .await
            .map(PgAuthStore::new)
            .map_err(|e| format!("PostgreSQL check failed: {e}"))
    }

    /// Run `migrate` and return what it prints.
    pub async fn migrate(&self, args: &MigrateArgs) -> Result<String, String> {
        let (schema, rule) = self.target()?;
        if args.print_roles {
            let tenant = validate_pg_login(
                "--tenant-login",
                args.tenant_login.as_deref().unwrap_or_default(),
            )?;
            let identity = match &args.identity_login {
                Some(login) if !self.shared_login => validate_pg_login("--identity-login", login)?,
                None if self.shared_login => tenant,
                _ => {
                    return Err(
                        "--print-roles needs either --identity-login or --shared-login".to_owned(),
                    );
                }
            };
            return Ok(rule.role_statements(tenant, identity));
        }
        let url = args
            .migrator_database_url
            .as_ref()
            .ok_or("migrate needs OXI_AUTH_MIGRATOR_DATABASE_URL")?;
        let catalog = permissions::load(self.permissions_file.as_deref())?;
        let options = connect_options(url)?;
        let report = oxi_auth_pg::migrate(
            &options,
            &schema,
            &rule,
            &catalog,
            Duration::from_secs(args.lock_wait_secs),
        )
        .await
        .map_err(|e| e.to_string())?;
        if let Some(months) = args.audit_keep_months {
            let months = Some(months).filter(|months| *months > 0);
            oxi_auth_pg::keep_audit_months(&options, &schema, months)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(serde_json::json!({
            "schema": schema.as_str(),
            "applied": report.applied,
            "database_is_newer": report.database_is_newer,
            "unmentioned_permissions": report.unmentioned_permissions,
        })
        .to_string())
    }
}

/// Another host is only reached over TLS with a checked certificate.
fn connect_options(url: &SecretString) -> Result<PgConnectOptions, String> {
    let raw = url.expose_secret().trim();
    if !raw.starts_with("postgres://") && !raw.starts_with("postgresql://") {
        return Err("a PostgreSQL URL starts with postgres:// or postgresql://".to_owned());
    }
    // The address would win over the checked host name, and `PgConnectOptions` does not show it.
    if raw.to_ascii_lowercase().contains("hostaddr=") {
        return Err("hostaddr is not supported in a PostgreSQL URL".to_owned());
    }
    // The driver error may repeat the URL, and with it the password.
    let options =
        PgConnectOptions::from_str(raw).map_err(|_| "invalid PostgreSQL URL".to_owned())?;
    let verified = matches!(
        options.get_ssl_mode(),
        PgSslMode::VerifyFull | PgSslMode::VerifyCa
    );
    if options.get_socket().is_none() && !is_loopback(options.get_host()) && !verified {
        return Err(
            "a PostgreSQL server on another host needs sslmode=verify-full or sslmode=verify-ca"
                .to_owned(),
        );
    }
    Ok(options)
}

fn validate_pg_login<'a>(flag: &str, raw: &'a str) -> Result<&'a str, String> {
    if raw.is_empty()
        || raw.len() > 63
        || !raw
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b';' | b'\\'))
    {
        return Err(format!(
            "{flag}: must be a valid 1..=63 character PostgreSQL login name"
        ));
    }
    Ok(raw)
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        database: DatabaseArgs,
        #[command(subcommand)]
        command: Commands,
    }

    /// The same nesting as in `main.rs`: options of the server, then a subcommand with its own.
    #[derive(clap::Subcommand)]
    enum Commands {
        Migrate(MigrateArgs),
    }

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["test"].iter().chain(args))
    }

    #[test]
    fn options_of_the_server_and_of_migrate_fit_together() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn remote_database_needs_verified_tls() {
        for good in [
            "postgres://u:p@127.0.0.1:5432/auth",
            "postgres://u:p@[::1]/auth",
            "postgresql://u@localhost/auth",
            "postgres://u@db.example/auth?sslmode=verify-full",
            "postgres://u@db.example/auth?sslmode=verify-ca",
        ] {
            assert!(connect_options(&SecretString::new(good)).is_ok(), "{good}");
        }
        for bad in [
            "postgres://u:secret@db.example/auth",
            "postgres://u:secret@db.example/auth?sslmode=require",
            "postgres://u:secret@localhost/auth?host=db.example",
            "postgres://u:secret@localhost/auth?hostaddr=203.0.113.1",
            "postgres://u:secret@localhost:port/auth",
            "mysql://u:secret@localhost/auth",
        ] {
            let err = connect_options(&SecretString::new(bad)).unwrap_err();
            assert!(!err.contains("secret"), "{err}");
        }
    }

    #[tokio::test]
    async fn one_login_for_both_modes_is_an_explicit_choice() {
        let url = "postgres://u@127.0.0.1:1/auth";
        let cli = parse(&[
            "--database-url",
            url,
            "migrate",
            "--migrator-database-url",
            url,
        ])
        .unwrap();
        let err = cli.database.connect(1).await.unwrap_err();
        assert!(err.contains("OXI_AUTH_IDENTITY_DATABASE_URL"), "{err}");
        assert!(
            parse(&[
                "--database-url",
                url,
                "--identity-database-url",
                url,
                "--shared-login",
                "migrate",
                "--migrator-database-url",
                url,
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn print_roles_needs_no_database() {
        let print = async |args: &[&str]| {
            let cli = parse(args).unwrap();
            let Commands::Migrate(migrate) = &cli.command;
            cli.database.migrate(migrate).await
        };
        let separate = print(&[
            "--schema",
            "auth_staff",
            "migrate",
            "--print-roles",
            "--tenant-login",
            "app",
            "--identity-login",
            "app_identity",
        ])
        .await
        .unwrap();
        assert!(separate.contains("CREATE ROLE \"auth_staff_tenant\" NOLOGIN"));
        assert!(separate.contains("GRANT \"auth_staff_identity\" TO \"app_identity\""));
        let shared = print(&[
            "--shared-login",
            "migrate",
            "--print-roles",
            "--tenant-login",
            "app",
        ])
        .await
        .unwrap();
        assert!(shared.contains("GRANT \"oxi_auth_identity\" TO \"app\""));
        assert!(
            print(&["migrate", "--print-roles", "--tenant-login", "app"])
                .await
                .is_err()
        );
    }
}
