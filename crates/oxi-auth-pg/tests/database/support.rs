//! One server for the test binary, one database for a test.

use std::process::Child;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};

use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::people::{Member, NewContact, NewMembership, NewPerson, StartingRole};
use oxi_auth_core::ports::{NewOrganization, PeopleStore, PlaceStore};
use oxi_auth_core::rights::PermissionCatalog;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::{
    AuthDb, AuthPools, DEFAULT_LOCK_WAIT, IsolationRule, MigrationReport, PgAuthStore, SchemaName,
    migrate,
};

#[path = "../../../oxi-auth-axum/tests/support/containers.rs"]
mod containers;

use containers::{SUPERUSER, connect_when_ready, postgres_dsn, spawn_watchdog, start_postgres};

/// Logins of the server. The migrator is an ordinary one, as in a project.
pub const MIGRATOR: &str = "migrator";
pub const READER_APP: &str = "reader_app";
pub const READER_APP_IDENTITY: &str = "reader_app_identity";
pub const STAFF_APP: &str = "staff_app";
pub const STAFF_APP_IDENTITY: &str = "staff_app_identity";
/// Login of a project that reaches its own role and the roles of both schemas.
pub const PROJECT_APP: &str = "project_app";
/// Role a project works under.
pub const PROJECT_ROLE: &str = "project_room";

/// All tests connect at the same moment, and a busy host may stall for longer than usual.
const ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

static SERVER: OnceCell<Server> = OnceCell::const_new();

struct Server {
    container: String,
    port: u16,
    drop_tx: mpsc::Sender<String>,
    /// Its closing pipe tells the watchdog to remove the container.
    _watchdog: Child,
}

impl Server {
    async fn start() -> Self {
        let name = format!("oxi-auth-test-pg19-db-{}", Uuid::now_v7().simple());
        let watchdog = spawn_watchdog(&[&name]);
        let port = start_postgres(&name, 400);
        let superuser = connect_when_ready(port).await;
        for login in [
            MIGRATOR,
            READER_APP,
            READER_APP_IDENTITY,
            STAFF_APP,
            STAFF_APP_IDENTITY,
            PROJECT_APP,
        ] {
            run(
                &superuser,
                format!("CREATE ROLE {login} LOGIN PASSWORD 'test_password'"),
            )
            .await;
        }
        let (reader, staff) = (Target::reader(), Target::staff());
        run(
            &superuser,
            reader.rule.role_statements(READER_APP, READER_APP_IDENTITY),
        )
        .await;
        run(
            &superuser,
            staff.rule.role_statements(STAFF_APP, STAFF_APP_IDENTITY),
        )
        .await;
        run(
            &superuser,
            format!(
                "CREATE ROLE {PROJECT_ROLE} NOLOGIN;
                 GRANT {PROJECT_ROLE}, auth_reader_tenant, auth_reader_identity,
                       auth_staff_tenant, auth_staff_identity
                 TO {PROJECT_APP} WITH INHERIT FALSE, SET TRUE;"
            ),
        )
        .await;
        superuser.close().await;
        Self {
            container: name,
            port,
            drop_tx: spawn_reaper(port),
            _watchdog: watchdog,
        }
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

/// Run statements that are part of a test.
pub async fn run(pool: &PgPool, sql: impl Into<String>) {
    let sql = sql.into();
    if let Err(err) = sqlx::raw_sql(AssertSqlSafe(sql.clone()))
        .execute(pool)
        .await
    {
        panic!("{sql}: {err}");
    }
}

/// SQLSTATE of a failed statement.
pub fn code<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    result
        .unwrap_err()
        .as_database_error()
        .and_then(|err| err.code())
        .unwrap_or_default()
        .into_owned()
}

/// One schema of the module.
#[derive(Debug, Clone)]
pub struct Target {
    pub schema: SchemaName,
    pub rule: IsolationRule,
    pub catalog: Arc<PermissionCatalog>,
}

impl Target {
    pub fn reader() -> Self {
        Self::named("auth_reader")
    }

    pub fn staff() -> Self {
        Self::named("auth_staff")
    }

    fn named(schema: &str) -> Self {
        Self {
            schema: SchemaName::new(schema).unwrap(),
            rule: IsolationRule::new(format!("{schema}_tenant"), format!("{schema}_identity"))
                .unwrap(),
            catalog: catalog(),
        }
    }
}

/// Only the permissions of the module.
pub fn catalog() -> Arc<PermissionCatalog> {
    Arc::new(PermissionCatalog::module_only().unwrap())
}

/// Empty database of one test.
#[must_use]
pub struct Database {
    name: String,
    container: String,
    port: u16,
    drop_tx: mpsc::Sender<String>,
}

impl Drop for Database {
    fn drop(&mut self) {
        let name = std::mem::take(&mut self.name);
        if !name.is_empty() {
            let _ = self.drop_tx.send(name);
        }
    }
}

impl Database {
    pub async fn create() -> Self {
        let server = SERVER.get_or_init(Server::start).await;
        let database = Self {
            name: format!("t_{}", Uuid::now_v7().simple()),
            container: server.container.clone(),
            port: server.port,
            drop_tx: server.drop_tx.clone(),
        };
        let postgres = pool(&postgres_dsn(server.port, SUPERUSER, "postgres"), 1).await;
        run(&postgres, format!("CREATE DATABASE {}", database.name)).await;
        run(
            &postgres,
            format!("GRANT CREATE ON DATABASE {} TO {MIGRATOR}", database.name),
        )
        .await;
        postgres.close().await;
        database
    }

    /// Database with the schema of `target` installed.
    pub async fn with(target: &Target) -> Self {
        let database = Self::create().await;
        database.migrate(target).await;
        database
    }

    /// Clone this database via `CREATE DATABASE ... TEMPLATE` to simulate a backup copy.
    ///
    /// The caller must close pools connected to `self` first. The returned [`Database`] shares
    /// the background reaper so the cloned copy is always dropped even if a test panics.
    pub async fn clone_copy(&self) -> Self {
        let copy = Self {
            name: format!("t_backup_{}", Uuid::now_v7().simple()),
            container: self.container.clone(),
            port: self.port,
            drop_tx: self.drop_tx.clone(),
        };
        let postgres = pool(&postgres_dsn(self.port, SUPERUSER, "postgres"), 1).await;
        run(
            &postgres,
            format!(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE datname = '{}' AND pid <> pg_backend_pid()",
                self.name
            ),
        )
        .await;
        run(
            &postgres,
            format!("CREATE DATABASE {} TEMPLATE {}", copy.name, self.name),
        )
        .await;
        postgres.close().await;
        copy
    }

    /// Name of the temporary test database on the shared server.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Docker container running PostgreSQL 19 for this test binary.
    pub fn container_name(&self) -> &str {
        &self.container
    }

    pub fn dsn(&self, login: &str) -> String {
        postgres_dsn(self.port, login, &self.name)
    }

    pub fn options(&self, login: &str) -> PgConnectOptions {
        self.dsn(login).parse().unwrap()
    }

    pub async fn pool(&self, login: &str, connections: u32) -> PgPool {
        pool(&postgres_dsn(self.port, login, &self.name), connections).await
    }

    /// For preparing and inspecting a test. The module never works as a superuser.
    pub async fn superuser(&self) -> PgPool {
        self.pool(SUPERUSER, 2).await
    }

    pub async fn migrate(&self, target: &Target) -> MigrationReport {
        migrate(
            &self.options(MIGRATOR),
            &target.schema,
            &target.rule,
            &target.catalog,
            DEFAULT_LOCK_WAIT,
        )
        .await
        .unwrap()
    }

    /// A login for each mode, with so many connections.
    pub fn separate(
        &self,
        tenant: &str,
        most: u32,
        identity: &str,
        most_identity: u32,
    ) -> AuthPools {
        AuthPools::separate(
            &self.options(tenant),
            most,
            &self.options(identity),
            most_identity,
        )
        .with_acquire_timeout(ACQUIRE_TIMEOUT)
    }

    /// The module as a server runs it: a login for each mode.
    pub async fn connect(&self, target: &Target) -> oxi_auth_core::AuthResult<PgAuthStore> {
        let (tenant, identity) = if target.schema == Target::staff().schema {
            (STAFF_APP, STAFF_APP_IDENTITY)
        } else {
            (READER_APP, READER_APP_IDENTITY)
        };
        AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            self.separate(tenant, 2, identity, 2),
            Arc::clone(&target.catalog),
        )
        .await
        .map(PgAuthStore::new)
    }

    /// The module on the login of a project, with connections of its own.
    pub async fn connect_shared(&self, target: &Target, pool: &PgPool) -> PgAuthStore {
        AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            AuthPools::shared_login(&pool.connect_options(), 2),
            Arc::clone(&target.catalog),
        )
        .await
        .map(PgAuthStore::new)
        .unwrap()
    }
}

async fn pool(dsn: &str, connections: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect(dsn)
        .await
        .unwrap()
}

/// New organization.
pub async fn tenant(store: &PgAuthStore) -> Uuid {
    let id = Uuid::now_v7();
    organization(store, id).await;
    id
}

pub async fn organization(store: &PgAuthStore, tenant_id: Uuid) {
    let organization = NewOrganization {
        tenant_id,
        kind: "organization".to_owned(),
        name: "Organization".to_owned(),
        allow_self_signup: false,
    };
    store
        .create_organization(organization, chrono::Utc::now())
        .await
        .unwrap();
}

pub fn email(name: &str) -> Contact {
    Email::parse(&format!("{name}@example.org")).unwrap().into()
}

/// Somebody with a proved email.
pub fn person(name: &str) -> NewPerson {
    NewPerson {
        contacts: vec![NewContact::imported(email(name), chrono::Utc::now())],
        ..NewPerson::default()
    }
}

/// The same person as an owner of the organization.
pub async fn member(store: &PgAuthStore, tenant_id: Uuid, name: &str) -> Member {
    let membership = NewMembership {
        tenant_id,
        requires_second_factor: false,
        role: Some(StartingRole::OwnerByServer),
    };
    store
        .create_member(person(name), membership, chrono::Utc::now())
        .await
        .unwrap()
}

/// The role of the organization with this name, made when there is none.
pub async fn role(store: &PgAuthStore, tenant_id: Uuid, name: &str) -> Uuid {
    let mut tx = store.db().tenant_write(tenant_id).await.unwrap();
    let id = sqlx::query_scalar(
        "WITH made AS (INSERT INTO role (id, tenant_id, name) VALUES (uuidv7(), $1, $2)
                       ON CONFLICT DO NOTHING RETURNING id)
         SELECT id FROM made UNION ALL SELECT id FROM role WHERE name = $2",
    )
    .bind(tenant_id)
    .bind(name)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

/// Names of the roles the member has.
pub async fn role_names(store: &PgAuthStore, member: &Member) -> Vec<String> {
    let mut tx = store.db().tenant_read(member.tenant_id).await.unwrap();
    let names = sqlx::query_scalar(
        "SELECT r.name FROM role_assignment a JOIN role r ON r.id = a.role_id
         WHERE a.membership_id = $1 AND a.revoked_at IS NULL ORDER BY r.name",
    )
    .bind(member.membership_id)
    .fetch_all(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    names
}

/// Pool with one connection that goes through this process, and a counter of its round trips: how
/// often the client speaks after the server did.
///
/// A test runs on one thread, so an answer never arrives while a future is being polled. Every
/// question to the server is then a separate step, however busy the machine is.
pub async fn through_proxy(options: PgConnectOptions) -> (PgPool, Arc<AtomicUsize>) {
    let trips = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = (options.get_host().to_owned(), options.get_port());
    let counter = Arc::clone(&trips);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let mut server = TcpStream::connect(server.clone()).await.unwrap();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let (mut from_client, mut from_server) = ([0; 8192], [0; 8192]);
                let mut server_spoke = true;
                loop {
                    tokio::select! {
                        Ok(n @ 1..) = client.read(&mut from_client) => {
                            if server_spoke {
                                counter.fetch_add(1, Ordering::SeqCst);
                            }
                            server_spoke = false;
                            server.write_all(&from_client[..n]).await.unwrap();
                        }
                        Ok(n @ 1..) = server.read(&mut from_server) => {
                            server_spoke = true;
                            client.write_all(&from_server[..n]).await.unwrap();
                        }
                        else => break,
                    }
                }
            });
        }
    });
    let pool = PgPoolOptions::new()
        .max_connections(1)
        // By default the pool pings a connection before it hands it out, one more round trip.
        .test_before_acquire(false)
        .connect_with(options.port(port))
        .await
        .unwrap();
    (pool, trips)
}
