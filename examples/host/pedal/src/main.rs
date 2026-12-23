//! The rental as a program: `pedal roles`, `pedal migrate`, `pedal found`, `pedal serve`.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::ports::{DynBreachChecker, EventsNotNeeded};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::BreachedPasswordFile;
use oxi_auth_providers::mail::{
    LetterCourier, MailServer, SenderAddress, SmtpEncryption, SmtpServer,
};
use pedal::auth::{self, Address, Kind, RIDERS, STAFF, Secrets};
use pedal::bikes::{self, Staff};
use pedal::database::{self, Database};
use pedal::mail;
use pedal::riders::{self, Riders};
use sqlx::PgPool;

mod found;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("roles") => print!("{}", database::role_statements()?),
        Some("migrate") => database::migrate(&env("PEDAL_OWNER_DATABASE_URL")?.parse()?).await?,
        Some("found") => found::run().await?,
        Some("serve") => serve().await?,
        _ => return Err("use: pedal roles | migrate | found | serve".into()),
    }
    Ok(())
}

async fn connect() -> Result<Database, Box<dyn Error>> {
    let app = PgPool::connect(&env("PEDAL_DATABASE_URL")?).await?;
    let staff_identity = env("PEDAL_STAFF_IDENTITY_DATABASE_URL")?.parse()?;
    Ok(Database::connect(app, &staff_identity).await?)
}

fn passwords() -> Result<PasswordGate, Box<dyn Error>> {
    let breached = BreachedPasswordFile::open(Path::new(&env("PEDAL_BREACH_FILE")?))?;
    Ok(PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(breached)),
        WeakPasswordList::builtin(),
    ))
}

async fn serve() -> Result<(), Box<dyn Error>> {
    let db = connect().await?;
    let address = Address {
        origin: env("PEDAL_ORIGIN")?,
        host: env("PEDAL_HOST")?,
        trusted_proxies: vec!["127.0.0.1".parse()?],
        country: "KZ".parse()?,
    };
    let passwords = passwords()?;
    let letters = mail::sender(
        MailServer::Smtp(SmtpServer {
            host: env("PEDAL_MAIL_HOST")?,
            port: 465,
            encryption: SmtpEncryption::Tls,
            hello_name: address.host.clone(),
            username: env("PEDAL_MAIL_USER")?,
            password: SecretString::new(env("PEDAL_MAIL_PASSWORD")?),
            trusted_ca_pem: None,
            timeout: Duration::from_secs(15),
            max_concurrent: 4,
            allow_legacy_tls12: false,
        }),
        SenderAddress {
            name: "Pedal".to_owned(),
            address: format!("hello@{}", address.host),
        },
        BTreeMap::new(),
    )?;

    // One file of keys and one salt for each kind of people, rendered from the secret store into
    // memory and never into the image or the repository.
    let secrets = PathBuf::from(env("PEDAL_SECRETS_DIR")?);
    let sign_in = async |kind: &Kind, name: &str, store: &PgAuthStore| {
        let secrets = Secrets {
            key_file: &secrets.join(format!("{name}-keys.json")),
            pseudonym_salt: SecretString::new(
                std::fs::read_to_string(secrets.join(format!("{name}-salt")))?.trim(),
            ),
        };
        let (passwords, letters) = (passwords.clone(), letters.clone());
        auth::sign_in(kind, &address, secrets, store, passwords, letters).await
    };
    let rider_auth = sign_in(&RIDERS, "riders", &db.riders).await?;
    let staff_auth = sign_in(&STAFF, "staff", &db.staff).await?;

    for store in [db.riders.clone(), db.staff.clone()] {
        // Pedal has no use for events. Whoever has one passes an `EventSink` of their own.
        let never = std::future::pending();
        tokio::spawn(async move { store.run_in_background(&EventsNotNeeded, never).await });
    }
    // Letters about security wait in the store. They stop going out when `running` is dropped.
    let (running, stop) = tokio::sync::watch::channel(false);
    for auth in [&rider_auth, &staff_auth] {
        let courier = LetterCourier::from_delivery(auth.letter_delivery());
        tokio::spawn(courier.in_time_zone("UTC")?.run(stop.clone()));
    }

    let backgrounds = [rider_auth.background(), staff_auth.background()];
    let app = auth::routes(&rider_auth, &staff_auth)
        .merge(riders::routes(Riders {
            db: db.clone(),
            company: env("PEDAL_COMPANY_ID")?.parse()?,
            auth: rider_auth,
        }))
        .merge(bikes::routes(Staff {
            db: db.clone(),
            auth: staff_auth,
        }))
        .merge(Router::new().route("/readyz", get(ready)).with_state(db));
    let listener = tokio::net::TcpListener::bind(env("PEDAL_BIND")?).await?;
    // Without the address of the client everybody shares one count of attempts.
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app).await?;
    for background in backgrounds {
        background.finish().await;
    }
    drop(running);
    Ok(())
}

/// The same check of both schemas as at the start.
async fn ready(State(db): State<Database>) -> StatusCode {
    let both =
        db.riders.verify_readiness().await.is_ok() && db.staff.verify_readiness().await.is_ok();
    if both {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}
