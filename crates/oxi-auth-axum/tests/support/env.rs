//! Ready-to-use environment of one test: its own database, key prefix, clock, and router.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use axum::Router;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use oxi_auth_axum::{
    AuthBuilder, AuthRouterState, AuthSetup, Sites, TelegramBotConfig, build_router,
};
use oxi_auth_core::AuthResult;
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyDomain, KeyRings};
use oxi_auth_core::mail::MailKindSpec;
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthFlowIntent, OAuthProviderConfig,
    OAuthProviderKind, OAuthStateRecord, TelegramEnvironment,
};
use oxi_auth_core::one_time;
use oxi_auth_core::password::{AdmittedPassword, PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{
    Member, NewContact, NewMembership, NewName, NewPerson, Person, StartingRole,
};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, AttemptStore, ByServer, DynAttemptStore, DynBreachChecker,
    NewOrganization, NoDocuments, PeopleStore, PlaceSpec, PlaceStore,
};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing, SecretString, domain_hash_hex};
use oxi_auth_core::session::BffSigningKey;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::mail::{
    MailConfig, MailServer, MailSettings, MailTemplates, ResendServer, SenderAddress,
    TemplateRules, read_template_dir,
};
use oxi_auth_providers::{
    BreachedPasswordFile, PasskeyConfig, ProjectMailSender, StandardProviders, TokioPasswordHasher,
};
use oxi_auth_valkey::{AcceleratedAttempts, ValkeyAttemptStore};
use sqlx::postgres::{PgArguments, PgQueryResult};
use sqlx::query::Query;
use sqlx::{Connection, PgConnection, Postgres};
use tokio::sync::OnceCell;
use url::Url;
use uuid::Uuid;
use wiremock::MockServer;

use super::infra::{SharedInfra, TestDatabase};
use crate::fakes;

pub const ISSUER: &str = "https://auth.example.test";
pub const AUDIENCE: &str = "oxi-api";
pub const PSEUDONYM_SALT: &str = "super-secret-realm-pseudonym-salt-2026";
pub const ALICE: &str = "alice@example.test";
pub const PASSWORD: &str = "alice-super-secure-nist-passphrase-2026!";
pub const EXT_ISSUER: &str = "https://idp.external.example";
pub const EXT_SUBJECT: &str = "ext-sub-CaseSensitive-001";
pub const EXT_NONCE: &str = "fixed-test-nonce";
pub const RP_ID: &str = "localhost";
pub const RP_ORIGIN: &str = "http://localhost:8085";
pub const TELEGRAM_BOT_ID: &str = "888888";

/// The tiny list for tests, the same file a developer starts the server with.
pub const BREACH_TEST_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../oxi-auth-providers/testdata/breached-test.bin"
);

/// Argon2id digest of [`PASSWORD`], computed once: most tests only need a user who can sign in.
static PASSWORD_HASH: OnceCell<String> = OnceCell::const_new();

/// Deterministic shared clock so tests verify exact 8s grace boundaries and step-up freshness.
#[derive(Clone)]
pub struct SharedClock {
    now: Arc<RwLock<DateTime<Utc>>>,
}

impl SharedClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(RwLock::new(start)),
        }
    }

    pub fn advance(&self, delta: Duration) {
        let mut guard = self.now.write().expect("clock lock");
        *guard += delta;
    }
}

impl Clock for SharedClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.read().expect("clock lock")
    }
}

/// Where attempts are counted. PostgreSQL holds everything else in every case.
#[derive(Clone, Copy)]
pub enum LimitStore {
    SharedValkey,
    /// A Valkey of the test itself, which it may stop.
    Valkey {
        port: u16,
    },
    PostgresOnly,
}

/// What a test may change before its environment starts.
#[derive(Clone, Copy)]
pub struct EnvOptions {
    pub tenant_connections: u32,
    pub identity_connections: u32,
    pub limits: LimitStore,
}

impl Default for EnvOptions {
    fn default() -> Self {
        Self {
            tenant_connections: 4,
            identity_connections: 2,
            limits: LimitStore::SharedValkey,
        }
    }
}

/// Builder type wired by [`TestEnv`].
pub type TestAuthBuilder = AuthBuilder<PgAuthStore, StandardProviders>;

#[derive(Clone)]
struct SharedAttempts(Arc<DynAttemptStore<'static>>);

impl AttemptStore for SharedAttempts {
    async fn take(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        self.0.take(key, limit).await
    }

    async fn peek(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        self.0.peek(key, limit).await
    }

    async fn give_back(&self, key: CountKey<'_>) -> AuthResult<()> {
        self.0.give_back(key).await
    }

    async fn clear(&self, key: CountKey<'_>) -> AuthResult<()> {
        self.0.clear(key).await
    }
}

struct EnvDefaults {
    providers: StandardProviders,
    keys: KeyRings,
    password_gate: PasswordGate,
    mail_sender: ProjectMailSender,
    clock: SharedClock,
    bff_key: BffSigningKey,
    ext_server_uri: String,
    telegram_token: SecretString,
    telegram_key: SigningKey,
}

impl EnvDefaults {
    fn builder(&self, pg: PgAuthStore, attempts: SharedAttempts) -> TestAuthBuilder {
        AuthRouterState::builder(AuthSetup {
            store: pg,
            providers: self.providers.clone(),
            keys: self.keys.clone(),
            pseudonym_salt: SecretString::new(PSEUDONYM_SALT),
            password_gate: self.password_gate.clone(),
            public_base_url: "https://auth.example.test".to_owned(),
            sites: Sites::single("https://auth.example.test").unwrap(),
            title: "OxiAuth".to_owned(),
            session_cookie: "__Host-oxi_refresh".to_owned(),
            phone_country: "KZ".parse().unwrap(),
        })
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .service_name("oxi-auth-test")
        .deployment_realm("test-realm")
        .clock(Arc::new(self.clock.clone()))
        .bff_signing_keys(vec![self.bff_key.clone()])
        .mfa_rate_limit(RateLimitPolicy::new(50, 60).unwrap())
        .refresh_rate_limit(RateLimitPolicy::new(100, 60).unwrap())
        .oauth_providers(BTreeMap::from([(
            "ext_oidc".to_owned(),
            external_oidc_provider(&self.ext_server_uri),
        )]))
        .telegram_bots(BTreeMap::from([(
            TELEGRAM_BOT_ID.to_owned(),
            TelegramBotConfig {
                bot_id: TELEGRAM_BOT_ID.to_owned(),
                bot_token: self.telegram_token.clone(),
                environment: TelegramEnvironment::Production,
                third_party_ed25519_pubkey: self.telegram_key.verifying_key(),
                max_age_secs: 300,
            },
        )]))
        .attempts(attempts)
        .mail_sender(self.mail_sender.clone())
        .consent_policy(NoDocuments)
    }
}

pub struct TestEnv {
    options: EnvOptions,
    valkey_url: Option<String>,
    valkey_prefix: String,
    defaults: EnvDefaults,
    attempts: SharedAttempts,
    pub clock: SharedClock,
    pub pg: PgAuthStore,
    pub state: Arc<AuthRouterState>,
    pub app: Router,
    pub access_ring: Arc<RwLock<Ed25519KeyRing>>,
    pub bff_key: BffSigningKey,
    pub telegram_key: SigningKey,
    pub telegram_token: SecretString,
    pub password_hasher: TokioPasswordHasher,
    /// External IdP and Resend, the only edges that are faked.
    pub ext_server: MockServer,
    /// How many letters to an address a test has read.
    pub(super) read_letters: Mutex<BTreeMap<String, usize>>,
    database: TestDatabase,
}

impl TestEnv {
    pub async fn start() -> Self {
        Self::start_with(EnvOptions::default()).await
    }

    pub async fn start_with(options: EnvOptions) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let infra = SharedInfra::get().await;
        let database = infra.create_database().await;
        let valkey_url = match options.limits {
            LimitStore::SharedValkey => Some(infra.valkey_url(0)),
            LimitStore::Valkey { port } => Some(format!("redis://127.0.0.1:{port}")),
            LimitStore::PostgresOnly => None,
        };
        let valkey_prefix = format!("t_{}", Uuid::now_v7().simple());
        let clock = SharedClock::new(Utc::now());

        let pg = database
            .connect(options.tenant_connections, options.identity_connections)
            .await;
        let attempts = attempt_store(valkey_url.as_deref(), &valkey_prefix, &pg).await;

        // External wiremock ONLY for uncontrollable third-party OIDC IdP & Resend Email HTTP edges!
        let ext_server = fakes::start_external_http_fakes(
            &SigningKey::from_bytes(&[0x77; 32]),
            EXT_ISSUER,
            "oxi-ext-client",
            EXT_SUBJECT,
            EXT_NONCE,
            clock.now(),
        )
        .await;

        // Separate AccessJwt vs IdJwt domains and an HKDF-AEAD sealing ring.
        let access_k1 =
            Ed25519KeyPair::from_seed("acc-v1", KeyDomain::AccessJwt, [0x11; 32]).unwrap();
        let id_k1 = Ed25519KeyPair::from_seed("id-v1", KeyDomain::IdJwt, [0x33; 32]).unwrap();
        let access_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(access_k1)));
        let id_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(id_k1)));
        let sealing_keys = Arc::new(RwLock::new(SealingKeyRing::new(
            SealingKey::from_bytes("seal-v1", [0xaa; 32]).unwrap(),
        )));
        let refresh_keys = Arc::new(RwLock::new(SealingKeyRing::new(
            SealingKey::from_bytes("refresh-v1", [0xbb; 32]).unwrap(),
        )));
        let keys = KeyRings::new(
            Arc::clone(&access_ring),
            id_ring,
            sealing_keys,
            refresh_keys,
        )
        .unwrap();
        let bff_key = BffSigningKey {
            bff_id: "bff-alpha".to_owned(),
            secret: SecretString::new("super-secret-bff-hmac-key-for-real-suite-2026"),
        };
        let telegram_key = SigningKey::from_bytes(&[0x55; 32]);
        let telegram_token = SecretString::new("888888:AATestTelegramTokenForRealSuite");
        let password_hasher = TokioPasswordHasher::default_owasp();
        let password_gate = PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(
                BreachedPasswordFile::open(Path::new(BREACH_TEST_FILE)).unwrap(),
            )),
            WeakPasswordList::builtin(),
        );
        let mail_sender = mail_over_resend(&ext_server.uri(), &[]);
        let passkey_cfg = PasskeyConfig::new(RP_ID, RP_ORIGIN, "OxiAuth").unwrap();
        let providers = StandardProviders::new(&passkey_cfg)
            .unwrap()
            .with_hasher(password_hasher.clone());

        let defaults = EnvDefaults {
            providers,
            keys,
            password_gate,
            mail_sender,
            clock: clock.clone(),
            bff_key: bff_key.clone(),
            ext_server_uri: ext_server.uri(),
            telegram_token: telegram_token.clone(),
            telegram_key: telegram_key.clone(),
        };
        let state = defaults
            .builder(pg.clone(), attempts.clone())
            .build()
            .unwrap();

        Self {
            options,
            valkey_url,
            valkey_prefix,
            defaults,
            attempts,
            clock,
            pg,
            app: build_router(Arc::clone(&state)),
            state,
            access_ring,
            bff_key,
            telegram_key,
            telegram_token,
            password_hasher,
            ext_server,
            read_letters: Mutex::default(),
            database,
        }
    }

    pub fn identity_dsn(&self) -> &str {
        &self.database.identity_dsn
    }

    pub fn tenant_dsn(&self) -> &str {
        &self.database.tenant_dsn
    }

    pub fn refresh_keys(&self) -> SealingKeyRing {
        self.defaults.keys.refresh().read().unwrap().clone()
    }

    /// Build a fresh [`KeyRings`] using `access` together with this environment's ID, sealing, and
    /// refresh rings.
    pub fn keys_with_access(&self, access: Arc<RwLock<Ed25519KeyRing>>) -> KeyRings {
        KeyRings::new(
            access,
            Arc::clone(self.defaults.keys.id()),
            Arc::clone(self.defaults.keys.sealing()),
            Arc::clone(self.defaults.keys.refresh()),
        )
        .unwrap()
    }

    pub fn sealing_keys(&self) -> Arc<RwLock<SealingKeyRing>> {
        Arc::clone(self.defaults.keys.sealing())
    }

    pub fn refresh_key_ring(&self) -> Arc<RwLock<SealingKeyRing>> {
        Arc::clone(self.defaults.keys.refresh())
    }

    /// Run one statement the way the module does it inside an organization, for changes the store
    /// has no operation for.
    pub async fn execute_as_tenant(
        &self,
        tenant_id: Uuid,
        query: Query<'_, Postgres, PgArguments>,
    ) -> Result<PgQueryResult, sqlx::Error> {
        let tenant = tenant_id.to_string();
        execute_in_mode(&self.database.tenant_dsn, "auth_tenant", &tenant, query).await
    }

    /// The same in the identity mode.
    pub async fn execute_as_identity(
        &self,
        query: Query<'_, Postgres, PgArguments>,
    ) -> Result<PgQueryResult, sqlx::Error> {
        execute_in_mode(&self.database.identity_dsn, "auth_identity", "", query).await
    }

    /// Router state over the same stores with a changed configuration via [`AuthBuilder`].
    /// Build a state via [`AuthBuilder`] returning any configuration validation error.
    pub fn try_state_with(
        &self,
        change: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
    ) -> oxi_auth_core::AuthResult<Arc<AuthRouterState>> {
        let builder = self
            .defaults
            .builder(self.pg.clone(), self.attempts.clone());
        change(builder).build()
    }

    pub fn state_with(
        &self,
        change: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
    ) -> Arc<AuthRouterState> {
        self.try_state_with(change).unwrap()
    }

    /// Router over the same stores with a changed configuration via [`AuthBuilder`].
    pub fn app_with(&self, change: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder) -> Router {
        build_router(self.state_with(change))
    }

    /// Second server process: its own PostgreSQL pools and Valkey connection, shared keys and data.
    pub async fn second_replica(&self) -> Replica {
        self.build_replica(|builder| builder).await
    }

    /// The same with a changed configuration via [`AuthBuilder`].
    pub async fn second_replica_with(
        &self,
        change: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
    ) -> Router {
        self.build_replica(change).await.app
    }

    async fn build_replica(
        &self,
        change: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
    ) -> Replica {
        let pg = self
            .database
            .connect(
                self.options.tenant_connections,
                self.options.identity_connections,
            )
            .await;
        let attempts = attempt_store(self.valkey_url.as_deref(), &self.valkey_prefix, &pg).await;
        let builder = self.defaults.builder(pg.clone(), attempts);
        let app = build_router(change(builder).build().unwrap());
        Replica { pg, app }
    }

    /// A new organization with its root place, which has the same id.
    pub async fn tenant(&self, name: &str) -> Uuid {
        let tenant_id = Uuid::now_v7();
        let organization = NewOrganization {
            tenant_id,
            kind: "organization".to_owned(),
            name: name.to_owned(),
            allow_self_signup: false,
        };
        self.pg
            .create_organization(organization, self.clock.now())
            .await
            .unwrap();
        tenant_id
    }

    /// A new place right below `parent`. The root of an organization has the id of its tenant.
    pub async fn place(&self, tenant_id: Uuid, parent: Uuid, kind: &str) -> Uuid {
        let id = Uuid::now_v7();
        let place = PlaceSpec {
            id,
            parent_id: parent,
            kind: kind.to_owned(),
            name: format!("{kind} {id}"),
        };
        self.pg
            .put_places(ByServer, tenant_id, vec![place], self.clock.now())
            .await
            .unwrap();
        id
    }

    /// A new role with these permissions.
    pub async fn role(&self, tenant_id: Uuid, permissions: &[&str]) -> Uuid {
        let role = Uuid::now_v7();
        let create = sqlx::query(
            "INSERT INTO role (id, tenant_id, name, permissions) VALUES ($1, $2, $1::text, $3)",
        )
        .bind(role)
        .bind(tenant_id)
        .bind(permissions);
        self.execute_as_tenant(tenant_id, create).await.unwrap();
        role
    }

    /// Give the member a role of its own with these permissions at the place.
    pub async fn give(&self, member: &Member, permissions: &[&str], place: Uuid) {
        let role = self.role(member.tenant_id, permissions).await;
        let assign = sqlx::query(
            "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
             VALUES (uuidv7(), $1, $2, $3, $4)",
        )
        .bind(member.tenant_id)
        .bind(member.membership_id)
        .bind(role)
        .bind(place);
        let done = self.execute_as_tenant(member.tenant_id, assign).await;
        done.unwrap();
    }

    /// Take every role of the member at the place.
    pub async fn take(&self, member: &Member, place: Uuid) {
        let revoke = sqlx::query(
            "UPDATE role_assignment SET revoked_at = now()
             WHERE membership_id = $1 AND place_id = $2",
        )
        .bind(member.membership_id)
        .bind(place);
        let done = self.execute_as_tenant(member.tenant_id, revoke).await;
        assert_eq!(done.unwrap().rows_affected(), 1);
    }

    /// Somebody who takes part nowhere and has no way to sign in.
    pub async fn person(&self, name: &str) -> Person {
        let person = NewPerson {
            display_name: Some(NewName {
                text: name.to_owned(),
                confirmed: true,
            }),
            ..NewPerson::default()
        };
        self.pg
            .create_person(person, self.clock.now())
            .await
            .unwrap()
    }

    /// A new person at the organization, with a proved email and maybe a password.
    pub async fn member(
        &self,
        tenant_id: Uuid,
        email: &str,
        password: Option<&str>,
        role: Option<StartingRole>,
        requires_second_factor: bool,
    ) -> Member {
        let password_hash = match password {
            Some(PASSWORD) => Some(
                PASSWORD_HASH
                    .get_or_init(|| self.hash(PASSWORD))
                    .await
                    .clone(),
            ),
            Some(raw) => Some(self.hash(raw).await),
            None => None,
        };
        let person = NewPerson {
            contacts: vec![NewContact::imported(
                Email::parse(email).unwrap().into(),
                self.clock.now(),
            )],
            password_hash: password_hash.map(SecretString::new),
            ..NewPerson::default()
        };
        let membership = NewMembership {
            tenant_id,
            requires_second_factor,
            role,
        };
        self.pg
            .create_member(person, membership, self.clock.now())
            .await
            .unwrap()
    }

    /// Owner Alice with [`PASSWORD`] and no second factor.
    pub async fn alice(&self, tenant_id: Uuid) -> Member {
        self.member(
            tenant_id,
            ALICE,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await
    }

    pub async fn hash(&self, raw: &str) -> String {
        self.password_hasher
            .hash_new_password(self.admit(self.state.password_gate(), raw).await)
            .await
            .unwrap()
    }

    pub async fn admit(&self, gate: &PasswordGate, raw: &str) -> AdmittedPassword {
        let ctx = PasswordEnrollmentContext {
            mfa_enforced: false,
            contextual_terms: Vec::new(),
        };
        gate.admit(&SecretString::new(raw), &ctx).await.unwrap()
    }

    /// Store a pending OAuth flow bound to the browser that holds `bind_token`.
    pub async fn put_oauth_state(
        &self,
        tenant_id: Uuid,
        state: &str,
        bind_token: &str,
        intent: OAuthFlowIntent,
    ) {
        let record = OAuthStateRecord {
            state: state.to_owned(),
            tenant_id,
            provider_id: "ext_oidc".to_owned(),
            redirect_uri: "https://app.example.test/cb".to_owned(),
            nonce: EXT_NONCE.to_owned(),
            code_verifier: Some("verifier-s256-012345678901234567890123456789".to_owned()),
            browser_binding_hash: domain_hash_hex(
                "oxi-auth.oauth-browser.v1",
                bind_token.as_bytes(),
            ),
            intent,
            client: ClientKind::Browser,
            is_new_person: false,
            form_received: false,
            suggested_name: None,
            created_at: self.clock.now(),
            expires_at: self.clock.now() + Duration::minutes(10),
        };
        one_time::put(&self.pg, record, self.clock.now())
            .await
            .unwrap();
    }
}

async fn execute_in_mode(
    dsn: &str,
    role: &str,
    tenant: &str,
    query: Query<'_, Postgres, PgArguments>,
) -> Result<PgQueryResult, sqlx::Error> {
    let mut conn = PgConnection::connect(dsn).await?;
    let mut tx = conn.begin().await?;
    sqlx::query(
        r#"
        SELECT set_config('role', $1, true),
               set_config('app.tenant_id', $2, true),
               set_config('search_path', 'auth', true)
        "#,
    )
    .bind(role)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    let result = query.execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(result)
}

/// Second server process over the same data.
pub struct Replica {
    pub pg: PgAuthStore,
    pub app: Router,
}

fn external_oidc_provider(server_uri: &str) -> OAuthProviderConfig {
    OAuthProviderConfig {
        provider_id: "ext_oidc".to_owned(),
        kind: OAuthProviderKind::GenericOidc,
        issuer: EXT_ISSUER.to_owned(),
        authorization_endpoint: Url::parse("https://idp.external.example/authorize").unwrap(),
        token_endpoint: Url::parse(&format!("{server_uri}/token")).unwrap(),
        jwks_uri: Some(Url::parse(&format!("{server_uri}/jwks.json")).unwrap()),
        userinfo_endpoint: None,
        client_id: "oxi-ext-client".to_owned(),
        client_auth: OAuthClientAuth::ClientSecretPost {
            secret: SecretString::new("ext-secret"),
        },
        code_protection: OAuthCodeProtection::S256,
        allowed_redirect_uris: BTreeSet::from(["https://app.example.test/cb".to_owned()]),
        allowed_scopes: BTreeSet::from(["openid".to_owned()]),
        allowed_id_token_algs: BTreeSet::from([IdTokenAlg::EdDSA]),
    }
}

/// Texts of the mail tests, sent to the fake of Resend. A mail server would only slow these tests
/// down: `oxi-auth-providers` checks delivery with a real one.
/// Letters of the project over the fake Resend. A place may have a name of its own.
pub fn mail_over_resend(uri: &str, places: &[(Uuid, &str)]) -> ProjectMailSender {
    let templates =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../oxi-auth-providers/tests/mail/templates");
    let rules = TemplateRules {
        languages: ["kk", "ru", "en"].map(|tag| tag.parse().unwrap()).to_vec(),
        kinds: MailKindSpec::built_in(),
        secret_in_subject: false,
    };
    let templates = read_template_dir(&templates, None).unwrap();
    let settings = |name: &str| MailSettings {
        from: SenderAddress {
            name: name.to_owned(),
            address: "noreply@example.test".to_owned(),
        },
        reply_to: None,
        server: "resend".to_owned(),
    };
    ProjectMailSender::new(MailConfig {
        residency: ResidencyProfile::Gdpr,
        templates: MailTemplates::new(rules, BTreeMap::new(), &templates).unwrap(),
        servers: BTreeMap::from([(
            "resend".to_owned(),
            MailServer::Resend(ResendServer {
                endpoint: format!("{uri}/emails"),
                api_key: SecretString::new("re_test_key"),
            }),
        )]),
        project: Some(settings("Operator")),
        places: places
            .iter()
            .map(|(place, name)| (*place, settings(name)))
            .collect(),
    })
    .unwrap()
}

async fn attempt_store(valkey_url: Option<&str>, prefix: &str, pg: &PgAuthStore) -> SharedAttempts {
    let Some(url) = valkey_url else {
        return SharedAttempts(Arc::from(DynAttemptStore::new_box(pg.clone())));
    };
    let valkey = ValkeyAttemptStore::new(url, prefix).expect("Valkey address");
    let store = AcceleratedAttempts::connect(valkey, pg.clone())
        .await
        .expect("Valkey is new enough");
    SharedAttempts(Arc::from(DynAttemptStore::new_box(store)))
}
