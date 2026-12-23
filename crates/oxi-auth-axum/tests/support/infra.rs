//! Shared containers and per-test databases.
//!
//! One `postgres:19-alpine` and one `valkey/valkey:9.2.2-alpine` serve the whole test binary. Every
//! test gets its own database, copied from a template that is migrated once.

use std::process::Child;
use std::sync::{Arc, mpsc};
use std::time::Duration as StdDuration;

use oxi_auth_core::rights::{
    ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, Scope,
};
use oxi_auth_pg::{
    AuthDb, AuthPools, DEFAULT_LOCK_WAIT, IsolationRule, PgAuthStore, SchemaName, migrate,
};
use oxi_auth_valkey::ValkeyAttemptStore;
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::OnceCell;
use uuid::Uuid;

// The explicit path works both from `mod infra` and from `#[path] mod infra` of another crate.
#[path = "containers.rs"]
pub mod containers;

use containers::{
    SUPERUSER, connect_when_ready, postgres_dsn, resolve_docker_port, run_container,
    spawn_watchdog, start_postgres,
};

const TEMPLATE_DB: &str = "oxi_auth_template";
/// About 45 tests, each with at most two replicas of 4 + 2 connections.
const PG_MAX_CONNECTIONS: u32 = 600;

/// All tests connect at the same moment, and a busy CI host may stall for longer than usual.
const ACQUIRE_TIMEOUT: StdDuration = StdDuration::from_secs(30);

/// Schema of the module in every test database.
const SCHEMA: &str = "auth";
const TENANT_ROLE: &str = "auth_tenant";
const IDENTITY_ROLE: &str = "auth_identity";
const TENANT_LOGIN: &str = "auth_app";
const IDENTITY_LOGIN: &str = "auth_app_identity";
/// Without a mount of its own Docker creates a volume for `/data` on the host disk.
const VALKEY_TMPFS: &str = "/data:rw,noexec,nosuid,size=64m";
const VALKEY_MEMORY: &str = "128m";

static INFRA: OnceCell<SharedInfra> = OnceCell::const_new();

pub struct SharedInfra {
    pg_port: u16,
    valkey_port: u16,
    drop_tx: mpsc::Sender<String>,
    /// Holds the pipe whose closing tells the watchdog to remove the containers.
    _watchdog: Child,
}

/// Database that belongs to a single test, with the module already installed.
#[must_use]
pub struct TestDatabase {
    pub tenant_dsn: String,
    pub identity_dsn: String,
    name: String,
    drop_tx: mpsc::Sender<String>,
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let name = std::mem::take(&mut self.name);
        if !name.is_empty() {
            let _ = self.drop_tx.send(name);
        }
    }
}

impl TestDatabase {
    /// Store with its own pools, as one server process has them.
    pub async fn connect(&self, tenant_connections: u32, identity_connections: u32) -> PgAuthStore {
        let (schema, rule) = isolation();
        let pools = AuthPools::separate(
            &self.tenant_dsn.parse().expect("tenant DSN"),
            tenant_connections,
            &self.identity_dsn.parse().expect("identity DSN"),
            identity_connections,
        )
        .with_acquire_timeout(ACQUIRE_TIMEOUT);
        AuthDb::connect(schema, rule, pools, Arc::new(catalog()))
            .await
            .map(PgAuthStore::new)
            .expect("PostgreSQL store")
    }
}

/// Row isolation of every test database.
fn isolation() -> (SchemaName, IsolationRule) {
    (
        SchemaName::new(SCHEMA).expect("schema name"),
        IsolationRule::new(TENANT_ROLE, IDENTITY_ROLE).expect("role names"),
    )
}

/// A project whose people read and write resources.
fn catalog() -> PermissionCatalog {
    let own = |code: &str, implies: &[&str]| PermissionSpec {
        code: code.to_owned(),
        scope: Scope::Place,
        implies: implies.iter().map(|code| (*code).to_owned()).collect(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person, Performer::Service, Performer::Agent],
    };
    let specs = vec![
        own("resources:read", &[]),
        own("resources:write", &["resources:read"]),
        PermissionSpec {
            code: "resources:approve".to_owned(),
            scope: Scope::Place,
            implies: vec![],
            confirmation: ConfirmationRule::PersonOrDelegation,
            performers: vec![Performer::Person, Performer::Agent],
        },
    ];
    PermissionCatalog::of_project(specs, vec![]).expect("a correct catalog")
}

impl SharedInfra {
    pub async fn get() -> &'static Self {
        INFRA.get_or_init(Self::start).await
    }

    async fn start() -> Self {
        let suffix = Uuid::now_v7().simple().to_string();
        let pg_name = format!("oxi-auth-test-pg19-{suffix}");
        let vk_name = format!("oxi-auth-test-vk9-{suffix}");
        let watchdog = spawn_watchdog(&[&pg_name, &vk_name]);

        let pg_port = std::thread::scope(|scope| {
            let postgres = scope.spawn(|| start_postgres(&pg_name, PG_MAX_CONNECTIONS));
            run_container(
                &vk_name,
                "6379",
                &["--memory", VALKEY_MEMORY, "--tmpfs", VALKEY_TMPFS],
                "valkey/valkey:9.2.2-alpine",
                &["valkey-server", "--save", "", "--appendonly", "no"],
            );
            postgres.join().expect("PostgreSQL container")
        });

        let infra = Self {
            pg_port,
            valkey_port: resolve_docker_port(&vk_name, "6379/tcp"),
            drop_tx: spawn_reaper(pg_port),
            _watchdog: watchdog,
        };
        infra.migrate_template().await;
        infra.wait_for_valkey().await;
        infra
    }

    /// Create logins and roles, then migrate the template as an ordinary login that owns nothing
    /// yet: a superuser would hide mistakes that only show up under FORCE ROW LEVEL SECURITY.
    async fn migrate_template(&self) {
        let superuser = connect_when_ready(self.pg_port).await;
        let (schema, rule) = isolation();
        for sql in [
            "CREATE ROLE migrator LOGIN PASSWORD 'test_password'".to_owned(),
            format!("CREATE ROLE {TENANT_LOGIN} LOGIN PASSWORD 'test_password'"),
            format!("CREATE ROLE {IDENTITY_LOGIN} LOGIN PASSWORD 'test_password'"),
            rule.role_statements(TENANT_LOGIN, IDENTITY_LOGIN),
            format!("CREATE DATABASE {TEMPLATE_DB} OWNER migrator"),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&superuser)
                .await
                .expect("prepare the test server");
        }
        superuser.close().await;

        let options = self
            .dsn("migrator", TEMPLATE_DB)
            .parse()
            .expect("migrator DSN");
        // The connection is closed afterwards: PostgreSQL refuses to copy a database in use.
        migrate(&options, &schema, &rule, &catalog(), DEFAULT_LOCK_WAIT)
            .await
            .expect("module migrations");
    }

    async fn wait_for_valkey(&self) {
        let mut vk_ready = false;
        for _ in 0..40 {
            let valkey = ValkeyAttemptStore::new(&self.valkey_url(0), "probe").expect("address");
            if valkey.check().await.is_ok() {
                vk_ready = true;
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(200)).await;
        }
        assert!(vk_ready, "valkey/valkey:9.2.2-alpine did not become ready");
    }

    /// Copy the migrated template into a fresh database.
    pub async fn create_database(&self) -> TestDatabase {
        let name = format!("t_{}", Uuid::now_v7().simple());
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(StdDuration::from_secs(30))
            .connect(&self.dsn(SUPERUSER, "postgres"))
            .await
            .expect("admin connection");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {name} TEMPLATE {TEMPLATE_DB}"
        )))
        .execute(&admin)
        .await
        .expect("copy the template database");
        admin.close().await;
        TestDatabase {
            tenant_dsn: self.dsn(TENANT_LOGIN, &name),
            identity_dsn: self.dsn(IDENTITY_LOGIN, &name),
            name,
            drop_tx: self.drop_tx.clone(),
        }
    }

    pub fn valkey_url(&self, db: u8) -> String {
        format!("redis://127.0.0.1:{}/{db}", self.valkey_port)
    }

    fn dsn(&self, login: &str, database: &str) -> String {
        postgres_dsn(self.pg_port, login, database)
    }
}

/// Drops finished test databases on one background connection so tmpfs holds only active tests.
fn spawn_reaper(port: u16) -> mpsc::Sender<String> {
    let (tx, rx) = mpsc::channel::<String>();
    let dsn = postgres_dsn(port, SUPERUSER, "postgres");
    let _ = std::thread::Builder::new()
        .name("pg-test-reaper".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let mut admin: Option<PgPool> = None;
            while let Ok(name) = rx.recv() {
                rt.block_on(async {
                    if admin.is_none() {
                        let Ok(created) = PgPoolOptions::new()
                            .max_connections(1)
                            .acquire_timeout(ACQUIRE_TIMEOUT)
                            .connect(&dsn)
                            .await
                        else {
                            return;
                        };
                        admin = Some(created);
                    }
                    if let Some(pool) = admin.as_ref() {
                        let sql = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
                        let _ = sqlx::raw_sql(AssertSqlSafe(sql)).execute(pool).await;
                    }
                });
            }
        });
    tx
}
