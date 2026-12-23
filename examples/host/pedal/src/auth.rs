//! Sign-in of both kinds of people: two routers of the module in one application.

use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use oxi_auth_axum::{
    AuthBuilder, AuthRouterState, AuthSetup, Sites, TrustedProxyNet, build_auth_routes,
};
use oxi_auth_core::contact::DefaultCountry;
use oxi_auth_core::mail::MailSender;
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::secret::SecretString;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::{KeyFile, PasskeyConfig, StandardProviders};

/// Where the application is reached from outside. Pages and routes share this address.
#[derive(Debug, Clone)]
pub struct Address {
    /// `https://pedal.example`, without a path.
    pub origin: String,
    /// `pedal.example`: passkeys belong to it for good.
    pub host: String,
    pub trusted_proxies: Vec<TrustedProxyNet>,
    /// Where a phone number without `+` is from.
    pub country: DefaultCountry,
}

/// What differs between the two kinds.
pub struct Kind {
    /// Path the routes are nested under. With the origin it is also who the tokens are from and for,
    /// so a token of a rider is a stranger's token for the staff.
    pub path: &'static str,
    pub cookie: &'static str,
    /// Shown in an authenticator application.
    pub title: &'static str,
    /// Employees get a letter when somebody signs in as them from a new device.
    pub new_device_letters: bool,
}

pub const RIDERS: Kind = Kind {
    path: "/auth/riders",
    cookie: "__Host-pedal_rider",
    title: "Pedal",
    new_device_letters: false,
};

pub const STAFF: Kind = Kind {
    path: "/auth/staff",
    cookie: "__Host-pedal_staff",
    title: "Pedal staff",
    new_device_letters: true,
};

/// Secrets of one kind of people. Riders and staff never share them.
pub struct Secrets<'a> {
    pub key_file: &'a Path,
    /// At least 16 characters, never changed.
    pub pseudonym_salt: SecretString,
}

/// Sign-in of one kind of people, ready to serve.
pub async fn sign_in(
    kind: &Kind,
    address: &Address,
    secrets: Secrets<'_>,
    store: &PgAuthStore,
    password_gate: PasswordGate,
    mail_sender: impl MailSender + 'static,
) -> Result<Arc<AuthRouterState>, Box<dyn Error>> {
    let keys = KeyFile::open(secrets.key_file)?;
    let passkeys = PasskeyConfig::new(&address.host, &address.origin, kind.title)?;
    let builder: AuthBuilder<_, _> = AuthRouterState::builder(AuthSetup {
        store: store.clone(),
        providers: StandardProviders::new(&passkeys)?,
        keys: keys.rings(),
        pseudonym_salt: secrets.pseudonym_salt,
        password_gate,
        public_base_url: format!("{}{}", address.origin, kind.path),
        sites: Sites::single(&address.origin)?,
        title: kind.title.to_owned(),
        session_cookie: kind.cookie.to_owned(),
        phone_country: address.country,
    })
    .issuer(format!("{}{}", address.origin, kind.path))
    .audience(format!("{}{}", address.origin, kind.path))
    .deployment_realm(format!("{}{}", address.origin, kind.path))
    .trusted_proxies(address.trusted_proxies.clone())
    .people_rules(PeopleRules {
        new_device_letters: kind.new_device_letters,
        ..PeopleRules::default()
    })
    .mail_sender(mail_sender);
    let auth = builder.build()?;
    // Before this no key signs. From now on the keys follow the database and the file.
    keys.follow(
        store.clone(),
        auth.deployment_realm(),
        AuthRouterState::system_clock(),
    )
    .await?;
    Ok(auth)
}

/// Both routers use the same paths, so each gets a prefix of its own.
pub fn routes(riders: &Arc<AuthRouterState>, staff: &Arc<AuthRouterState>) -> Router {
    Router::new()
        .nest(RIDERS.path, build_auth_routes(Arc::clone(riders)))
        .nest(STAFF.path, build_auth_routes(Arc::clone(staff)))
}
