//! A server for the test binary and a fresh rental for each test.

use std::path::Path;
use std::process::Child;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header::SET_COOKIE};
use http_body_util::BodyExt;
use oxi_auth_axum::AuthRouterState;
use oxi_auth_core::mail::{Mail, MailError, MailKind, MailSender, MailValue};
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::ports::DynBreachChecker;
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::BreachedPasswordFile;
use pedal::auth::{self, Address, Kind, RIDERS, STAFF, Secrets};
use pedal::bikes::{self, Staff};
use pedal::branches::found_company;
use pedal::database::{self, APP_LOGIN, Database, STAFF_IDENTITY_LOGIN};
use pedal::riders::{self, Riders};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "../../../../../crates/oxi-auth-axum/tests/support/containers.rs"]
mod containers;

pub use containers::SUPERUSER;
use containers::{connect_when_ready, postgres_dsn, spawn_watchdog, start_postgres};

pub const OWNER: &str = "pedal_owner";
pub const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/oxi-auth-providers/testdata/breached-test.bin"
);

pub const PASSWORD: &str = "copper lantern drifts westward";

static SERVER: OnceCell<Server> = OnceCell::const_new();

struct Server {
    port: u16,
    reaper: mpsc::Sender<String>,
    /// Its closing pipe tells the watchdog to remove the container.
    _watchdog: Child,
}

impl Server {
    async fn start() -> Self {
        let name = format!("pedal-test-pg-{}", Uuid::now_v7().simple());
        let watchdog = spawn_watchdog(&[&name]);
        let port = start_postgres(&name, 300);
        let superuser = connect_when_ready(port).await;
        for login in [OWNER, APP_LOGIN, STAFF_IDENTITY_LOGIN] {
            run(
                &superuser,
                format!("CREATE ROLE {login} LOGIN PASSWORD 'test_password'"),
            )
            .await;
        }
        run(&superuser, database::role_statements().unwrap()).await;
        superuser.close().await;
        let reaper = spawn_reaper(port);
        Self {
            port,
            reaper,
            _watchdog: watchdog,
        }
    }
}

fn spawn_reaper(port: u16) -> mpsc::Sender<String> {
    let (tx, rx) = mpsc::channel::<String>();
    let _ = std::thread::Builder::new()
        .name("pedal-pg-test-reaper".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let Ok(postgres) = PgPoolOptions::new()
                    .max_connections(1)
                    .acquire_timeout(Duration::from_secs(30))
                    .connect(&postgres_dsn(port, SUPERUSER, "postgres"))
                    .await
                else {
                    return;
                };
                while let Ok(name) = rx.recv() {
                    let sql = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
                    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                        .execute(&postgres)
                        .await;
                }
                postgres.close().await;
            });
        });
    tx
}

#[must_use = "keep the database alive until all pools are dropped"]
pub struct DatabaseGuard {
    name: String,
    reaper: mpsc::Sender<String>,
}

impl Drop for DatabaseGuard {
    fn drop(&mut self) {
        let _ = self.reaper.send(self.name.clone());
    }
}

async fn run(pool: &PgPool, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

async fn pool(port: u16, login: &str, database: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(3)
        .acquire_timeout(Duration::from_secs(30))
        .connect(&postgres_dsn(port, login, database))
        .await
        .unwrap()
}

async fn sign_in(
    kind: &Kind,
    seed: u8,
    store: &PgAuthStore,
    letters: &Letters,
) -> Arc<AuthRouterState> {
    let address = Address {
        origin: "https://pedal.example".to_owned(),
        host: "pedal.example".to_owned(),
        trusted_proxies: Vec::new(),
        country: "KZ".parse().unwrap(),
    };
    let secret = |part: u8| format!("{seed:02x}{part:02x}").repeat(16);
    let keys = json!({
        "access_jwt": { "active_kid": "access-1", "active_seed_hex": secret(1) },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": secret(2) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": secret(3) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": secret(4) },
    });
    let key_file = std::env::temp_dir().join(format!("pedal-keys-{}.json", Uuid::now_v7()));
    std::fs::write(&key_file, keys.to_string()).unwrap();
    let secrets = Secrets {
        key_file: &key_file,
        pseudonym_salt: SecretString::new(format!("only for tests of pedal schema {seed}")),
    };
    let breached = BreachedPasswordFile::open(Path::new(BREACH_FILE)).unwrap();
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(breached)),
        WeakPasswordList::builtin(),
    );
    let auth = auth::sign_in(kind, &address, secrets, store, gate, letters.clone())
        .await
        .unwrap();
    std::fs::remove_file(&key_file).unwrap();
    auth
}

/// A sender of the project's own: it keeps the letters instead of sending them.
#[derive(Clone, Default)]
pub struct Letters(Arc<Mutex<Vec<Letter>>>);

#[derive(Clone)]
pub struct Letter {
    pub kind: MailKind,
    pub to: String,
    pub code: String,
}

impl MailSender for Letters {
    async fn send(&self, mail: &Mail) -> Result<(), MailError> {
        let code = match mail.data.get("code") {
            Some(MailValue::Text(code)) => code.expose_secret().to_owned(),
            _ => String::new(),
        };
        self.0.lock().unwrap().push(Letter {
            kind: mail.kind.clone(),
            to: mail.recipient.expose().to_owned(),
            code,
        });
        Ok(())
    }
}

impl Letters {
    pub fn last(&self) -> Letter {
        self.0.lock().unwrap().last().cloned().unwrap()
    }

    pub fn of_kind(&self, kind: &MailKind) -> Vec<Letter> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|letter| &letter.kind == kind)
            .cloned()
            .collect()
    }
}

/// A company that has just opened.
pub struct Rental {
    pub db: Database,
    pub company: Uuid,
    pub app: Router,
    pub rider_auth: Arc<AuthRouterState>,
    pub staff_auth: Arc<AuthRouterState>,
    pub letters: Letters,
    /// Name of the database, for a second start of the application.
    pub name: String,
    /// Only for looking at the result of a test.
    pub superuser: PgPool,
    /// Kept last so every pool drops before the database is removed.
    _database: DatabaseGuard,
}

impl Rental {
    pub async fn open() -> Self {
        let server = SERVER.get_or_init(Server::start).await;
        let port = server.port;
        let name = format!("pedal_{}", Uuid::now_v7().simple());
        let postgres = pool(port, SUPERUSER, "postgres").await;
        run(&postgres, format!("CREATE DATABASE {name} OWNER {OWNER}")).await;
        postgres.close().await;

        let database = DatabaseGuard {
            name: name.clone(),
            reaper: server.reaper.clone(),
        };
        let db = Self::start_application(&name).await;

        let company = Uuid::now_v7();
        found_company(&db, company, "Pedal").await.unwrap();
        let letters = Letters::default();
        let rider_auth = sign_in(&RIDERS, 1, &db.riders, &letters).await;
        let staff_auth = sign_in(&STAFF, 2, &db.staff, &letters).await;
        let app = auth::routes(&rider_auth, &staff_auth)
            .merge(riders::routes(Riders {
                db: db.clone(),
                company,
                auth: Arc::clone(&rider_auth),
            }))
            .merge(bikes::routes(Staff {
                db: db.clone(),
                auth: Arc::clone(&staff_auth),
            }));
        Self {
            db,
            company,
            app,
            rider_auth,
            staff_auth,
            letters,
            superuser: pool(port, SUPERUSER, &name).await,
            name,
            _database: database,
        }
    }

    /// What a deployment does: migrate as the owner of the database, then start.
    pub async fn start_application(name: &str) -> Database {
        let port = SERVER.get_or_init(Server::start).await.port;
        let owner = postgres_dsn(port, OWNER, name).parse().unwrap();
        database::migrate(&owner).await.unwrap();
        Database::connect(
            pool(port, APP_LOGIN, name).await,
            &postgres_dsn(port, STAFF_IDENTITY_LOGIN, name)
                .parse()
                .unwrap(),
        )
        .await
        .unwrap()
    }

    /// A new rider proves the address and signs up.
    pub async fn sign_up(&self, email: &str, height_cm: i64) -> (StatusCode, Value) {
        let proof = self.prove(email).await;
        self.sign_up_with(&proof, height_cm).await
    }

    pub async fn sign_up_with(&self, proof: &str, height_cm: i64) -> (StatusCode, Value) {
        let rider = json!({
            "address_proof": proof,
            "name": "Aizhan",
            "password": PASSWORD,
            "height_cm": height_cm,
        });
        self.post("/riders", rider).await
    }

    /// Ask for a code, read the letter, type the code.
    pub async fn prove(&self, email: &str) -> String {
        let start = json!({
            "tenant_id": self.company,
            "email": email,
            "purpose": "address_validation",
        });
        let (status, challenge) = self
            .post("/auth/riders/v1/auth/email-otp/start", start)
            .await;
        assert_eq!(status, StatusCode::OK, "{challenge}");
        let letter = self.letters.last();
        assert_eq!(
            (letter.kind, letter.to.as_str()),
            (MailKind::ADDRESS_CODE, email)
        );
        let code = json!({
            "challenge_id": challenge["challenge_id"],
            "purpose": "address_validation",
            "code": letter.code,
        });
        let (status, answer) = self
            .post("/auth/riders/v1/auth/email-otp/verify", code)
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["address_proof"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()));
        self.send(request.unwrap()).await
    }

    /// A request with an access token.
    pub async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        let request = Request::get(path).header("authorization", format!("Bearer {token}"));
        self.send(request.body(Body::empty()).unwrap()).await
    }

    pub async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let (status, _, body) = self.send_full(request).await;
        (status, body)
    }

    pub async fn send_full(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            serde_json::from_slice(&body).unwrap_or_default(),
        )
    }

    pub async fn pool_as(&self, login: &str, max_connections: u32) -> PgPool {
        let port = SERVER.get_or_init(Server::start).await.port;
        PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(30))
            .connect(&postgres_dsn(port, login, &self.name))
            .await
            .unwrap()
    }

    pub async fn empty_database() -> (String, u16, DatabaseGuard) {
        let server = SERVER.get_or_init(Server::start).await;
        let port = server.port;
        let name = format!("pedal_{}", Uuid::now_v7().simple());
        let postgres = pool(port, SUPERUSER, "postgres").await;
        run(&postgres, format!("CREATE DATABASE {name} OWNER {OWNER}")).await;
        postgres.close().await;
        let guard = DatabaseGuard {
            name: name.clone(),
            reaper: server.reaper.clone(),
        };
        (name, port, guard)
    }

    pub fn dsn(port: u16, login: &str, database: &str) -> String {
        postgres_dsn(port, login, database)
    }

    pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        headers.get_all(SET_COOKIE).iter().find_map(|value| {
            let text = value.to_str().ok()?;
            let rest = text.strip_prefix(&prefix)?;
            Some(rest.split(';').next().unwrap_or_default().to_owned())
        })
    }

    pub async fn count(&self, table: &'static str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&self.superuser)
            .await
            .unwrap()
    }
}
