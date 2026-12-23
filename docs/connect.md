# Connect the module to your project

This guide connects Oxi Auth to a project that has its own database and its own Axum application. Every piece of code comes from [`examples/host`](../examples/host), a small bicycle rental called Pedal. CI builds it, runs it on PostgreSQL, and compares the quotes below with the code.

Pedal has two kinds of people. **Riders** sign up themselves. **Staff** work at branches. An address can belong to a rider and to an employee at once, and the two never mix.

## 1. Choose how to connect

| Your project | What to take |
|---|---|
| Rust and Axum, people of its own next to your tables | the crates, as in this guide |
| another language, or sign-in on an address of its own | `oxi-auth-server`, see [README](../README.md) |
| a service that only asks who is calling | [section 10](#10-a-service-that-only-asks-who-is-calling) |

You need PostgreSQL 19. Valkey is optional: it takes the counts of attempts off PostgreSQL on a busy server.

## 2. Add the crates

The [host workspace](../examples/host/Cargo.toml) uses local paths to the auth crates.
In a separate project, use the same Git source for all auth crates. Commit the
resolved `Cargo.lock`. The verifier has its own repository and release tag.

```sh
cargo add oxi-auth-core --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth
cargo add oxi-auth-pg --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth
cargo add oxi-auth-providers --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth
cargo add oxi-auth-axum --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth
# For a host that lends its own tenant transactions (section 12)
cargo add oxi-auth-rls --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth
# For the separate verification service (section 10)
cargo add oxi-auth-verify --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify --tag v0.4.0 --features axum
```

| Crate | What for |
|---|---|
| `oxi-auth-rls` | optional, host transactions with row-level security |
| `oxi-auth-core` | types and rules, no input or output |
| `oxi-auth-pg` | migrations, stores, transactions |
| `oxi-auth-valkey` | optional, counts of attempts |
| `oxi-auth-providers` | password hashing, breached passwords, mail, passkeys, external sign-in, and key files |
| `oxi-auth-journal` | optional, S3-compatible erasure journal on another machine |
| `oxi-auth-axum` | routes and extractors |
| `oxi-auth-verify` | only for a service that asks who is calling |

**Take the same version of `sqlx` as the module.** Your transaction is handed over to it, and two versions of `sqlx` have two different types of a transaction.

## 3. Prepare the database

Each kind of people is a copy of the module: a schema and two database roles that cannot log in. Your tables stay where they are.

[`pedal/src/database.rs`](../examples/host/pedal/src/database.rs):

```rust
/// Riders and staff never meet: another schema, other database roles.
pub fn riders() -> AuthResult<(SchemaName, IsolationRule)> {
    Ok((
        SchemaName::new("auth_rider")?,
        IsolationRule::new("auth_rider_tenant", "auth_rider_identity")?,
    ))
}
// ...
pub fn staff() -> AuthResult<(SchemaName, IsolationRule)> {
    Ok((
        SchemaName::new("auth_staff")?,
        IsolationRule::new("auth_staff_tenant", "auth_staff_identity")?,
    ))
}
```

**Roles.** The module prints the SQL, and somebody who may create roles runs it once. The logins exist before that.

[`pedal/src/database.rs`](../examples/host/pedal/src/database.rs):

```rust
/// SQL for whoever may create roles. It runs once, before the first migration.
pub fn role_statements() -> AuthResult<String> {
    let (_, riders) = riders()?;
    let (_, staff) = staff()?;
    Ok([
        // A rider and the profile appear in one transaction, so one login needs both roles.
        riders.role_statements(APP_LOGIN, APP_LOGIN),
        staff.role_statements(APP_LOGIN, STAFF_IDENTITY_LOGIN),
    ]
    .concat())
}
```

The first name is the login for work inside one organization, the second one the login that finds people by their address. Two logins are safer: SQL injected into an ordinary request then cannot reach contacts and passwords. One login for both is needed only where you create a person and your own row in one transaction, as Pedal does for riders.

**Migrations.** The module has its own journal in its own schema. Run it with the login that owns the database, before every release. Put it before your own migrations if your tables refer to its people.

[`pedal/src/database.rs`](../examples/host/pedal/src/database.rs):

```rust
/// Before every release, as the login that owns the database. The module comes first: a table of
/// the rental refers to its people.
pub async fn migrate(owner: &PgConnectOptions) -> Result<(), RentalError> {
    for ((schema, rule), known) in [
        (riders()?, permissions::riders()?),
        (staff()?, permissions::staff()?),
    ] {
        oxi_auth_pg::migrate(owner, &schema, &rule, &known, DEFAULT_LOCK_WAIT).await?;
    }
    let mut own = sqlx::migrate!("./migrations");
    // After a rollback the previous release meets a newer database. The module copes with it by
    // itself, the migrator of `sqlx` has to be told.
    own.set_ignore_missing(true);
    let mut rental = PgConnection::connect_with(owner).await?;
    own.run(&mut rental).await?;
    rental.close().await?;
    Ok(())
}
```

**Your tables** may refer to `person (id)` with a foreign key. A person is never deleted, only emptied, so the key needs no `ON DELETE`.

[`pedal/migrations/20261222120000_rental.sql`](../examples/host/pedal/migrations/20261222120000_rental.sql):

```sql
-- What the rental knows about a rider beyond the name and the contacts. A person is never deleted,
-- so the key needs no ON DELETE.
CREATE TABLE rider_profile (
    person_id UUID PRIMARY KEY REFERENCES auth_rider.person (id),
    height_cm SMALLINT NOT NULL CHECK (height_cm BETWEEN 80 AND 230)
);
```

**Connect.** The application refuses to start when a migration is missing or a right in the database is wrong, and the error names it.

[`pedal/src/database.rs`](../examples/host/pedal/src/database.rs):

```rust
/// Connections of one copy of the module. Some of its work runs in a transaction of its own, so it
/// never shares a pool with the rental: requests would wait for each other's connections.
const MODULE_CONNECTIONS: u32 = 10;
// ...
/// Fails when a migration is missing or a right in the database differs from what the module
/// expects.
pub async fn connect(app: PgPool, staff_identity: &PgConnectOptions) -> AuthResult<Self> {
    let login = app.connect_options();
    let (schema, rule) = riders()?;
    let pools = AuthPools::shared_login(&login, MODULE_CONNECTIONS);
    let riders = AuthDb::connect(schema, rule, pools, Arc::new(permissions::riders()?)).await?;
    let (schema, rule) = staff()?;
    let pools = AuthPools::separate(
        &login,
        MODULE_CONNECTIONS,
        staff_identity,
        MODULE_CONNECTIONS,
    );
    let staff = AuthDb::connect(schema, rule, pools, Arc::new(permissions::staff()?)).await?;
    Ok(Self {
        rental: app,
        riders: PgAuthStore::new(riders),
        staff: PgAuthStore::new(staff),
    })
}
```

**The module opens pools of its own.** It takes only the login from yours. Some of its work runs in a transaction of its own. If both shared one pool, a request that already holds a connection would wait for a second one, and a few such requests would stop everything. How many connections the database has to allow is in the [README](../README.md#database).

## 4. Create the organization and its places

An organization is the root of a tree of places. You choose the ids, so a branch and its place can share one. Pedal is one company, and its branches are places.

Before running [`pedal found`](../examples/host/pedal/src/found.rs), generate a UUID once and save it as `PEDAL_COMPANY_ID`. Keep that same value for retries and `pedal serve`. Set `PEDAL_FIRST_OWNER_EMAIL`, `PEDAL_FIRST_OWNER_NAME`, `PEDAL_FIRST_OWNER_PASSWORD_FILE` and `PEDAL_BREACH_FILE`. The command checks the inputs and password before it writes to either schema.

The two schemas use separate logins. The command commits the staff organization and its first owner together, then enables rider registration in the other schema. If the process stops between commits, check both schemas for the saved UUID before proceeding. The command refuses to take over an existing company.

The following helper creates the organizations alone for tests that set up their own members.

[`pedal/src/branches.rs`](../examples/host/pedal/src/branches.rs):

```rust
/// Create the company in both copies of the module, once.
pub async fn found_company(db: &Database, company: Uuid, name: &str) -> Result<(), RentalError> {
    let organization = |allow_self_signup| NewOrganization {
        tenant_id: company,
        kind: "company".to_owned(),
        name: name.to_owned(),
        allow_self_signup,
    };
    let now = Utc::now();
    db.riders
        .create_organization(organization(true), now)
        .await?;
    db.staff
        .create_organization(organization(false), now)
        .await?;
    Ok(())
}
```

A new branch appears in your table and in the module together. `in_tenant` works inside your transaction and gives your role and your search path back afterwards.

[`pedal/src/branches.rs`](../examples/host/pedal/src/branches.rs):

```rust
/// A branch of the rental and the place where roles of the staff are given, both or neither.
pub async fn open_branch(db: &Database, company: Uuid, name: &str) -> Result<Uuid, RentalError> {
    let branch = Uuid::now_v7();
    let mut tx = db.rental.begin().await?;
    sqlx::query("INSERT INTO branch (id, name) VALUES ($1, $2)")
        .bind(branch)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    let place = PlaceSpec {
        id: branch,
        parent_id: company,
        kind: "branch".to_owned(),
        name: name.to_owned(),
    };
    db.staff
        .db()
        .in_tenant(&mut tx, company, async |module| {
            put_places(module, ByServer, &[place], Utc::now()).await
        })
        .await?;
    tx.commit().await?;
    Ok(branch)
}
```

`put_places` can be repeated: it updates what is there and leaves other places alone. `ByServer` says that the project itself does it and nobody's rights are asked. When a person moves or suspends a place, take the operations of `ManagementStore`.

## 5. Create a person together with your profile

The name, the contacts, and the password belong to the module. Everything else about a rider is yours.

**The address is proved first.** Otherwise anybody could take the address of somebody else. The page of your sign-up form asks the sign-in routes (section 6):

1. `POST .../v1/auth/email-otp/start` with `tenant_id`, `email`, and the purpose `address_validation`. A code goes to the address, and the answer returns `challenge_id`.
2. `POST .../v1/auth/email-otp/verify` with `challenge_id`, `purpose` (`address_validation`), and `code`. The answer has `address_proof`, or `existing_account: true` when the address already has an owner. Then offer to sign in. When an imported account from an older system waits under an unproved address, the answer carries `older_account: true` alongside `address_proof`: offer either signing in with the older password or creating a new account.
3. The page sends the proof to your route together with the rest of the form.

**Unproved addresses moved from an older system.** If a person signs in with `POST .../v1/auth/login` using an imported address that was never proved (`awaits_proof`) and gives the right password, the server opens no session yet: it sends a one-time code to that address and answers `403` with `error: "address_proof_required"` and `challenge_id`. A wrong password still answers `401 invalid_credentials` without sending mail. Show a code input screen, verify the code with `POST .../v1/auth/email-otp/verify` (`purpose: "address_validation"`), and then repeat `POST .../v1/auth/login` with the same password to open the session.

**Starting a code in your own transaction.** If you call `start_address_validation` while saving a draft, drop the result on rollback. After commit, call `started.send_mail(sender, attempts, one_time).await?`. For background delivery, move the value from `if let Some(pending) = started.take_mail()` to the worker. The worker calls `pending.send(sender, attempts, one_time).await?`. Use the same attempt store and PostgreSQL store as the request. Implement `MailSender` for your transport. Keep the pending job intact until the worker is ready to send it.

Both paths charge all three send limits before the sender receives the letter. `Ok(false)` means there was nothing to send. A sender failure releases the reservation for a retry. A successful send stays charged even if a new start replaced the challenge during delivery. With an idempotency key, starting again after a recorded delivery returns the same challenge without mail. Until delivery is recorded, a new start can issue a fresh code.

Your route exchanges the proof for the address and creates everything in one transaction. If your insert fails, there is no person either, and the proof still works for the corrected form.

[`pedal/src/riders.rs`](../examples/host/pedal/src/riders.rs):

```rust
/// The person, the membership, and the profile appear together or not at all.
pub async fn sign_up(&self, new: NewRider) -> Result<Rider, RentalError> {
    // Only to refuse a password made of the address. The proof is used up further down.
    let store = &self.db.riders;
    let address =
        read_address_proof(store, self.company, &new.address_proof, Utc::now()).await?;
    let context = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec![address.key(), &new.name, "pedal"],
    };
    let password = self
        .auth
        .password_gate()
        .admit(&new.password, &context)
        .await?;
    // Slow on purpose, so it comes before the transaction.
    let hash = self
        .auth
        .password_hasher()
        .hash_new_password(password)
        .await?;

    let membership = NewMembership {
        tenant_id: self.company,
        requires_second_factor: false,
        role: None,
    };

    let mut tx = self.db.rental.begin().await?;
    let member = self
        .db
        .riders
        .db()
        .in_identity(&mut tx, async |module| {
            let now = Utc::now();
            let address =
                redeem_address_proof(module, self.company, &new.address_proof, now).await?;
            let person = NewPerson {
                display_name: Some(NewName {
                    text: new.name,
                    confirmed: true,
                }),
                locale: None,
                contacts: vec![NewContact::proved(address)],
                password_hash: Some(SecretString::new(hash)),
            };
            create_member(module, person, membership, now).await
        })
        .await?;
    sqlx::query("INSERT INTO rider_profile (person_id, height_cm) VALUES ($1, $2)")
        .bind(member.person_id)
        .bind(new.height_cm)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Rider {
        person_id: member.person_id,
        height_cm: new.height_cm,
    })
}
```

- **The password** goes through `PasswordGate`. The hasher accepts nothing else, so code that hashes a new password cannot skip the check. For imports from an older system, `NewPerson::password_hash` intentionally accepts a precomputed hash string (pass legacy hashes through `imported_password::mark_imported_hash`, see [Passwords of an older project](../README.md#passwords-of-an-older-project)).
- **Hash before you open the transaction.** It takes a noticeable part of a second on purpose.
- **`NewContact::imported` is not for sign-up forms.** It trusts the address without a proof. Use it to move people from another system and for the first owner.

## 6. Mount the sign-in routes

What differs between the two kinds of people:

[`pedal/src/auth.rs`](../examples/host/pedal/src/auth.rs):

```rust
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
// ...
pub const RIDERS: Kind = Kind {
    path: "/auth/riders",
    cookie: "__Host-pedal_rider",
    title: "Pedal",
    new_device_letters: false,
};
```

Embed the router with the `AuthSetup` + `AuthBuilder` + `build_auth_routes` contract. `AuthRouterState::builder` takes an `AuthSetup` containing only what your project knows; leaving a field out does not compile. Everything else on `AuthBuilder` has a safe default and a method to change it (`trusted_proxies`, `people_rules`, `mail_sender`, `sign_in_rules`, `attempts`, `consent_policy`, `merge_policy`).

Two named `SignInRules` presets cover common deployments:
- `SignInRules::general` (the default): email code and password as primary sign-in methods, with optional Passkey (`passkey_is_required_once_added = false`) and external providers.
- `SignInRules::staff_admin`: mandatory two-step sign-in with password plus email code on every sign-in (`remember_days = None`), blocking bare password-only and bare email-code-only logins while keeping Passkey and TOTP available as optional stronger upgrades.

[`pedal/src/auth.rs`](../examples/host/pedal/src/auth.rs):

```rust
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
```

- **The public address includes the prefix**, `https://pedal.example/auth/riders`. The tokens name it as their issuer and audience.
- **Two routers on one address need two cookie names.** With one name, signing in as a rider signs the employee out.
- **`follow` comes last.** Before it no key signs anything: the database decides which one may. Afterwards the keys keep up with other copies of your application, and `SIGHUP` reads the file again. What the file looks like is in [Signing keys](../README.md#signing-keys).
- **Behind a proxy** name it in `trusted_proxies`, or all people share its address.
- **Read `AuthRouterState` through its methods**, not its fields: `cross_site()`, `password_gate()`, `password_hasher()`, `letter_delivery()`, and `clock()`. That keeps your project building across releases when optional state fields are added.
- **Run preflight diagnostics before serving** with `AuthBuilder::preflight` (non-consuming, before `build`) or `AuthRouterState::preflight`. The returned `PreflightReport` checks `deployment_realm`, key rings, worst-case browser cookie budget (`<= 4096 B`), `SignInRules` and connected ports, database readiness/migrations, erasure readiness, and stored TOTP sealing samples without printing secrets or PII.

`build_auth_routes` gives you all routes of one kind of people. Both routers use the same paths, so nest each under its prefix.

[`pedal/src/auth.rs`](../examples/host/pedal/src/auth.rs):

```rust
/// Both routers use the same paths, so each gets a prefix of its own.
pub fn routes(riders: &Arc<AuthRouterState>, staff: &Arc<AuthRouterState>) -> Router {
    Router::new()
        .nest(RIDERS.path, build_auth_routes(Arc::clone(riders)))
        .nest(STAFF.path, build_auth_routes(Arc::clone(staff)))
}
```

Serve with the address of the client. Without it everybody shares one count of attempts, and the journal says `client_address_missing`:

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
// Without the address of the client everybody shares one count of attempts.
let app = app.into_make_service_with_connect_info::<SocketAddr>();
axum::serve(listener, app).await?;
```

`build_auth_routes` has no health routes, because you have your own. Ask each store there:

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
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
```

The module has work of its own: it prepares the coming months of the audit log, clears addresses from expired invitations, and gives you its events, such as "this agent has lost the case". Start it once for each kind of people. The receiver of events is an argument, so it cannot be forgotten; without one the table of events only grows.

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
for store in [db.riders.clone(), db.staff.clone()] {
    // Pedal has no use for events. Whoever has one passes an `EventSink` of their own.
    let never = std::future::pending();
    tokio::spawn(async move { store.run_in_background(&EventsNotNeeded, never).await });
}
```

## 7. Protect your own routes

Give your router a state that contains the `AuthRouterState` of its kind of people. Then an extractor in the arguments of a handler is the whole check.

[`pedal/src/riders.rs`](../examples/host/pedal/src/riders.rs):

```rust
/// What the routes of riders need.
#[derive(Clone)]
pub struct Riders {
    pub db: Database,
    pub company: Uuid,
    /// Sign-in of riders. The rental takes the rules for passwords from it.
    pub auth: Arc<AuthRouterState>,
}
// ...
/// Lets the module check a rider in the routes of the rental.
impl FromRef<Riders> for Arc<AuthRouterState> {
    fn from_ref(riders: &Riders) -> Self {
        Arc::clone(&riders.auth)
    }
}
```

[`pedal/src/riders.rs`](../examples/host/pedal/src/riders.rs):

```rust
pub fn routes(riders: Riders) -> Router {
    Router::new()
        .route("/riders", post(sign_up))
        .route("/riders/me", get(own_profile))
        // The routes of the module have this protection already, those of a project ask for it.
        .layer(riders.auth.cross_site().clone())
        .with_state(riders)
}
// ...
/// A signed-in rider. Anybody else has been refused before the handler runs.
async fn own_profile(
    State(riders): State<Riders>,
    InteractiveUserExtractor(rider): InteractiveUserExtractor,
) -> Result<Json<Rider>, RentalError> {
    let height_cm = sqlx::query_scalar("SELECT height_cm FROM rider_profile WHERE person_id = $1")
        .bind(rider.person_id)
        .fetch_one(&riders.db.rental)
        .await?;
    Ok(Json(Rider {
        person_id: rider.person_id,
        height_cm,
    }))
}
```

- **Put `CrossSiteProtection` on your routes.** The routes of the module already have it, yours do not.
- **One router, one kind of people.** A state can hold only one `AuthRouterState`, so routes of riders and of staff are two routers.

## 8. Ask for a permission at a place

A sign-in says who somebody is. What they may do is another question, and it is always asked about one place.

**The list of permissions and starter role templates is yours.** The migration writes both to the database (`permission_catalog` and `role_template`). Every organization created afterwards automatically gets a copy of each `RoleTemplate` next to its `Owner` role.

[`pedal/src/permissions.rs`](../examples/host/pedal/src/permissions.rs):

```rust
/// Read the bikes standing at a branch.
pub const BIKES_VIEW: &str = "bikes.view";
/// Give a bike of a branch to a rider.
pub const BIKES_HAND_OUT: &str = "bikes.hand_out";
/// Stable code of the starter mechanic role template.
pub const ROLE_MECHANIC: &str = "mechanic";
/// Display name of the starter mechanic role created for every organization.
pub const MECHANIC_NAME: &str = "Mechanic";
/// Stable code of the starter viewer role template.
pub const ROLE_VIEWER: &str = "viewer";
/// Display name of the starter viewer role created for every organization.
pub const VIEWER_NAME: &str = "Branch viewer";
// ...
pub fn staff() -> AuthResult<PermissionCatalog> {
    let view = PermissionSpec {
        code: BIKES_VIEW.to_owned(),
        scope: Scope::Place,
        implies: Vec::new(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person, Performer::Service],
    };
    let hand_out = PermissionSpec {
        code: BIKES_HAND_OUT.to_owned(),
        scope: Scope::Place,
        implies: vec![BIKES_VIEW.to_owned()],
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person],
    };
    let templates = vec![
        RoleTemplate {
            code: ROLE_MECHANIC.to_owned(),
            name: MECHANIC_NAME.to_owned(),
            permissions: vec![BIKES_HAND_OUT.to_owned()],
            version: 1,
        },
        RoleTemplate {
            code: ROLE_VIEWER.to_owned(),
            name: VIEWER_NAME.to_owned(),
            permissions: vec![BIKES_VIEW.to_owned()],
            version: 1,
        },
    ];
    Ok(
        PermissionCatalog::of_project(vec![view, hand_out], Vec::new())?
            .with_templates(templates)?,
    )
}
// ...
/// Riders have no roles.
pub fn riders() -> AuthResult<PermissionCatalog> {
    Ok(PermissionCatalog::module_only()?)
}
```

- A code, its scope, and what it implies never change after a release. A new meaning is a new code.
- Codes that begin with `auth.` belong to the module.
- **Starter role templates (`RoleTemplate`)** start at `version: 1`. Increment `version` whenever you change a template's name or permissions so `migrate` updates every organization whose copy has not been customized by hand. Copies edited via `edit_role` stay under the organization's control, and organizations can still create custom roles via `create_role`.

Because `create_organization` instantiates every `RoleTemplate` automatically, an owner can assign a starter role directly after looking it up with `RoleStore::roles_of` (or over HTTP via `GET /v1/auth/roles` and `POST /v1/auth/roles/assignments`):

[`pedal/tests/rental/bikes.rs`](../examples/host/pedal/tests/rental/bikes.rs):

```rust
// Starter roles come from `RoleTemplate` automatically when the company is founded.
let roles = staff.roles_of(company).await.unwrap();
let viewer = roles.iter().find(|r| r.name == VIEWER_NAME).unwrap();
assert_eq!(viewer.permissions, vec![BIKES_VIEW.to_owned()]);
let role = roles.iter().find(|r| r.name == MECHANIC_NAME).unwrap();
assert_eq!(role.permissions, vec![BIKES_HAND_OUT.to_owned()]);
let at_riverside = NewAssignment {
    holder: RoleHolder::Member(mechanic.membership_id),
    role_id: role.id,
    place_id: here,
    expires_at: None,
};
let assignment = staff
    .assign_role(company, actor, at_riverside)
    .await
    .unwrap();
```

**The first owner** comes from a command of the operator. After that people with the right to do it create roles, assign them, and invite others through `RoleStore` and `InvitationStore`.

[`pedal/src/staff.rs`](../examples/host/pedal/src/staff.rs):

```rust
/// Run once by the operator, never from a route: it trusts the address and gives every right.
pub async fn first_owner(
    db: &Database,
    company: Uuid,
    passwords: &PasswordGate,
    address: &str,
    name: &str,
    password: &SecretString,
) -> Result<Member, RentalError> {
    let context = PasswordEnrollmentContext {
        mfa_enforced: true,
        contextual_terms: vec![address, name, "pedal"],
    };
    let password = passwords.admit(password, &context).await?;
    let hash = TokioPasswordHasher::default_owasp()
        .hash_new_password(password)
        .await?;
    let now = Utc::now();
    let owner = NewPerson {
        display_name: Some(NewName {
            text: name.to_owned(),
            confirmed: true,
        }),
        locale: None,
        contacts: vec![NewContact::imported(Email::parse(address)?.into(), now)],
        password_hash: Some(SecretString::new(hash)),
    };
    let membership = NewMembership {
        tenant_id: company,
        requires_second_factor: true,
        role: Some(StartingRole::OwnerByServer),
    };
    Ok(db.staff.create_member(owner, membership, now).await?)
}
```

**The check** runs in the transaction that does the work. Its answer holds until the end: whoever takes the role away waits for you. A refusal is an error with a ready answer, so `?` is enough.

[`pedal/src/bikes.rs`](../examples/host/pedal/src/bikes.rs):

```rust
async fn hand_out(
    State(staff): State<Staff>,
    InteractiveUserExtractor(employee): InteractiveUserExtractor,
    Path((branch, bike)): Path<(Uuid, Uuid)>,
    Json(to): Json<HandOut>,
) -> Result<StatusCode, RentalError> {
    let mut tx = staff.db.rental.begin().await?;
    staff
        .db
        .staff
        .db()
        .in_tenant(&mut tx, employee.tenant_id, async |module| {
            // Nobody takes the right away between this answer and the end of the transaction.
            let confirmation = Confirmation::Absent;
            require(
                module,
                employee.person_id,
                BIKES_HAND_OUT,
                branch,
                confirmation,
            )
            .await
        })
        .await?;
    let rider = staff
        .db
        .riders
        .db()
        .in_tenant(&mut tx, employee.tenant_id, async |module| {
            // A merge or erasure of this rider waits until the handover commits.
            hold_person_here(module, to.rider_id).await
        })
        .await?;
    let rider_id = match rider {
        PersonNow::Same { .. } => to.rider_id,
        PersonNow::Merged { into, .. } => into,
        PersonNow::Leaving { .. } | PersonNow::Erased => {
            return Err(AuthError::NotFound("rider not found".to_owned()).into());
        }
    };
    let handed = sqlx::query(
        "UPDATE bike SET rider_id = $3 WHERE id = $1 AND branch_id = $2 AND rider_id IS NULL",
    )
    .bind(bike)
    .bind(branch)
    .bind(rider_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(if handed.rows_affected() == 1 {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::CONFLICT
    })
}
```

A role given at a branch works there and below it, and nowhere else. A place of another organization answers like one that does not exist. `hold_person_here` holds the target person for the duration of the transaction so a concurrent merge or erasure waits instead of leaving your row on a closed record, and returns `PersonNow::Merged { into, .. }` when the person already moved. When a permission has `ConfirmationRule::Person` or `ConfirmationRule::PersonOrDelegation`, compute `confirmation` with `oxi_auth_axum::confirmation_of(&staff.auth, &employee).await?` before opening the transaction.

A route that only reads takes `AuthPrincipal`, calls `require_access`, and needs no transaction:

[`pedal/src/bikes.rs`](../examples/host/pedal/src/bikes.rs):

```rust
/// Read-only route: checks the permission without opening a write transaction.
async fn list_bikes(
    State(staff): State<Staff>,
    caller: AuthPrincipal,
    Path(branch): Path<Uuid>,
) -> Result<Json<Vec<Bike>>, RentalError> {
    require_access(&staff.auth, &caller, BIKES_VIEW, branch).await?;
    let rows: Vec<(Uuid, Option<Uuid>)> =
        sqlx::query_as("SELECT id, rider_id FROM bike WHERE branch_id = $1 ORDER BY id")
            .bind(branch)
            .fetch_all(&staff.db.rental)
            .await?;
    let bikes = rows
        .into_iter()
        .map(|(id, rider_id)| Bike { id, rider_id })
        .collect();
    Ok(Json(bikes))
}
```

## 9. Send letters in your own words

The module decides when a letter is sent and what it must contain. The words and the mail server are yours.

[`pedal/src/mail.rs`](../examples/host/pedal/src/mail.rs):

```rust
/// `branches` write under their own name. Everybody else hears from the company.
///
/// The module checks every text here: a letter without its code, or with an unknown variable, stops
/// the start of the application.
pub fn sender(
    server: MailServer,
    company: SenderAddress,
    branches: BTreeMap<Uuid, SenderAddress>,
) -> AuthResult<ProjectMailSender> {
    let languages: Vec<Language> = vec!["kk".parse()?, "ru".parse()?, "en".parse()?];
    let mut letters = starter_templates(&languages);
    // The texts of the module fit any project. The rental replaces what it wants to say itself.
    for letter in &mut letters {
        if letter.kind == MailKind::ADDRESS_CODE && letter.language.as_str() == "en" {
            letter.subject = "Welcome to {{ sender_name }}".to_owned();
        }
    }
    let rules = TemplateRules {
        languages,
        kinds: MailKindSpec::built_in(),
        secret_in_subject: false,
    };
    let settings = |from| MailSettings {
        from,
        reply_to: None,
        server: "main".to_owned(),
    };
    ProjectMailSender::new(MailConfig {
        residency: ResidencyProfile::KzPdStrict,
        templates: MailTemplates::new(rules, BTreeMap::new(), &letters)?,
        servers: BTreeMap::from([("main".to_owned(), server)]),
        project: Some(settings(company)),
        places: branches
            .into_iter()
            .map(|(branch, from)| (branch, settings(from)))
            .collect(),
    })
}
```

`starter_templates` gives texts for every letter in Kazakh, Russian, and English. Replace what you want to say yourself, or read all texts from files, see [Mail](../README.md#mail). `preview` shows a letter without sending it, for your tests or an editor of texts.

Letters about security, such as a changed password, are written together with the change and go out later. Start a courier for each kind of people, or nobody sends them:

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
// Letters about security wait in the store. They stop going out when `running` is dropped.
let (running, stop) = tokio::sync::watch::channel(false);
for auth in [&rider_auth, &staff_auth] {
    let courier = LetterCourier::from_delivery(auth.letter_delivery());
    tokio::spawn(courier.in_time_zone("UTC")?.run(stop.clone()));
}
```

It does not start with a time zone it does not know. The employees of Pedal also hear about a sign-in from a new device, the riders do not, see `new_device_letters` in step 6.

To send in some other way, implement `MailSender`. The tests of Pedal do it to read the letters:

[`pedal/tests/rental/support.rs`](../examples/host/pedal/tests/rental/support.rs):

```rust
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
```

## 10. A service that only asks who is calling

Use `oxi-auth-verify` 0.4.0 with the feature `axum`. This service needs neither a database nor Valkey. The [examples for all nine languages](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/tree/v0.4.0/examples) use the same token contract. Put `TokenVerifier` directly into the router state, or expose it from your own state (or `Arc<State>`) via `FromRef`:

Set `TRAILS_ISSUER` and `TRAILS_AUDIENCE` to the values configured by Pedal. `TRAILS_COMPANY_ID` selects the tenant. `TRAILS_BIND` sets the listening address.

[`trails/src/lib.rs`](../examples/host/trails/src/lib.rs):

```rust
/// State of a service that keeps the verifier next to its own settings.
#[derive(Clone)]
pub struct ServiceState {
    pub tokens: TokenVerifier,
}

impl FromRef<ServiceState> for TokenVerifier {
    fn from_ref(state: &ServiceState) -> Self {
        state.tokens.clone()
    }
}

/// Accept interactive tokens for this issuer, audience and tenant.
pub fn policy(issuer: &str, audience: &str, tenant: &str) -> Result<AccessPolicy, InvalidPolicy> {
    AccessPolicy::new(issuer, audience, &[PrincipalKind::Interactive])?.require_tenant(tenant)
}

pub fn routes(verifier: TokenVerifier) -> Router {
    Router::new()
        .route("/trails/greeting", get(greeting))
        .with_state(ServiceState { tokens: verifier })
}

/// A token stays good until it expires, also after a sign-out. Where that matters ask the rental.
async fn greeting(caller: LocalJwksPrincipal) -> String {
    format!("rider {}", caller.claims.sub)
}
```

[`trails/src/main.rs`](../examples/host/trails/src/main.rs):

```rust
// Loads the public keys with the first token and keeps them fresh by itself.
let verifier = TokenVerifier::new(&format!("{issuer}/.well-known/jwks.json"), policy)?;
```

- A service that accepts both people and M2M services lists `&[PrincipalKind::Interactive, PrincipalKind::Service]` in `AccessPolicy::new` and reads `caller.claims.tenant_id` (always a canonical lowercase UUID) to scope its own database queries.
- Without usable keys the answer is 503 `keys_unavailable` and not 401: the token may be good.
- In tests `TokenVerifier::with_key_set` takes the keys without a network.

## 11. Upgrade and roll back

The first public tag establishes the baseline. For subsequent releases, test the upgrade and rollback on a shared database with `just compat`.

1. Take the new version of all crates of the module at once.
2. Run the migration of the new release. The old copies keep working.
3. Replace the copies one by one.
4. **To roll back, start the previous release.** Do not touch the database: there are no migrations backwards, and the previous release copes with a newer schema.

Your own migrator has to cope with it too. `sqlx` refuses a database with an unknown migration unless it is told otherwise:

[`pedal/src/database.rs`](../examples/host/pedal/src/database.rs):

```rust
let mut own = sqlx::migrate!("./migrations");
// After a rollback the previous release meets a newer database. The module copes with it by
// itself, the migrator of `sqlx` has to be told.
own.set_ignore_missing(true);
let mut rental = PgConnection::connect_with(owner).await?;
own.run(&mut rental).await?;
```

- Go back by one release only. The one before it may not know the tables any more.
- Do not skip releases on the way up for the same reason.
- **Permission catalog:** never change the `scope` or `implies` of a released permission; move removed codes to the second (`retired`) list of `PermissionCatalog::of_project` instead of deleting them. On rollback the previous release recognizes its own catalog fingerprint and tolerates codes added by the newer release.
- **Connections during rollout:** allow enough PostgreSQL connections for two copies of the application running side by side, see [Database](../README.md#database).
- **Signing keys during rollback:** a retired signing key stays usable for rollback for 24 hours after rotation, see [Signing keys](../README.md#signing-keys).

## 12. Transactions managed by `oxi-auth-rls`

A project that keeps its own tables behind `oxi-auth-rls` holds a `TenantTx<'_, ReadWrite>` instead of a raw `sqlx::Transaction`. Use `lend_transaction` to call the module inside the same transaction:

[`pedal/tests/rental/rls.rs`](../examples/host/pedal/tests/rental/rls.rs):

```rust
/// Hold the rider inside a `TenantTx` of `oxi-auth-rls`, then write the project's row in the same
/// transaction. The organization comes from the transaction itself (`tenant.as_uuid()`).
async fn write_order(
    tx: TenantTx<'_, ReadWrite>,
    riders: &AuthDb,
    rider_id: Uuid,
) -> Result<Uuid, OrderError> {
    let (mut tx, now) = tx
        .lend_transaction(async |raw, tenant| {
            riders
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    hold_person_here(module, rider_id).await
                })
                .await
        })
        .await?;
    let customer = match now {
        PersonNow::Same { .. } => rider_id,
        PersonNow::Merged { into, .. } => into,
        PersonNow::Leaving { .. } | PersonNow::Erased => return Err(OrderError::Gone),
    };
    let order_id = Uuid::now_v7();
    let tenant_id = tx.tenant_id().as_uuid();
    tx.execute(
        sqlx::query("INSERT INTO rental_order (id, tenant_id, rider_id) VALUES ($1, $2, $3)")
            .bind(order_id)
            .bind(tenant_id)
            .bind(customer),
    )
    .await?;
    tx.commit().await?;
    Ok(order_id)
}
```

- **Pass `tenant.as_uuid()` from the closure** to `in_tenant` so the organization comes from the transaction itself and cannot drift.
- **Before and after the loan**, `oxi-auth-rls` verifies that the connection is `READ COMMITTED`, writable, back on the login role, and still bound to the same `app.tenant_id` in the same transaction.
- **On error or drop**, the transaction is rolled back and not returned; module errors come back unchanged as `LendError::Borrower(AuthError::...)`.
- **Both crates open their own pools.** `IsolationRule::role_statements` grants the module roles `WITH INHERIT FALSE, SET TRUE`, which satisfies `RlsPools::verify_runtime_role`.

You can lend the same `TenantTx` more than once in sequence, for example to check a staff permission granted by a `RoleTemplate` (`require`) and hold the target rider (`hold_person_here`) in the same atomic transaction:

[`pedal/tests/rental/rls.rs`](../examples/host/pedal/tests/rental/rls.rs):

```rust
/// Check the employee's branch right and hold the rider inside one `oxi-auth-rls` `TenantTx`, then
/// write the project's row atomically.
async fn hand_out_order(
    tx: TenantTx<'_, ReadWrite>,
    staff: &AuthDb,
    riders: &AuthDb,
    employee_id: Uuid,
    branch: Uuid,
    rider_id: Uuid,
) -> Result<Uuid, OrderError> {
    let (tx, _) = tx
        .lend_transaction(async |raw, tenant| {
            staff
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    require(
                        module,
                        employee_id,
                        BIKES_HAND_OUT,
                        branch,
                        Confirmation::Absent,
                    )
                    .await
                })
                .await
        })
        .await?;
    write_order(tx, riders, rider_id).await
}
```
