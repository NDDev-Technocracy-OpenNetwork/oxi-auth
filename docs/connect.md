# Connect the module to your project

This guide connects Oxi Auth to a project that has its own database and its own Axum application. The Rust, SQL and Cargo dependency excerpts come from [`examples/host`](../examples/host), a small bicycle rental called Pedal. CI builds it, runs it on PostgreSQL, and compares the quotes below with the code.

Pedal has two kinds of people. **Riders** sign up themselves. **Staff** work at branches. An address can belong to a rider and to an employee at once, and the two never mix.

## 1. Choose how to connect

| Your project | What to take |
|---|---|
| Rust and Axum, people of its own next to your tables | the crates, as in this guide |
| another language, or sign-in on an address of its own | `oxi-auth-server`, see [README](../README.md) |
| a service that only asks who is calling | [section 10](#10-a-service-that-only-asks-who-is-calling) |

You need PostgreSQL 19. Valkey is optional: it takes the counts of attempts off PostgreSQL on a busy server.

## 2. Add the crates

Use Rust 1.100.1 (edition 2024). To try Pedal in a clean project, run `cargo new --bin --edition 2024 pedal`. Copy [src](../examples/host/pedal/src) and [migrations](../examples/host/pedal/migrations) into the package, replacing the generated `src/main.rs`. Run the commands below inside `pedal`. The example imports its own library as `pedal`.

Add these entries under `[dependencies]` in `Cargo.toml`. Pedal uses **sqlx 0.9.1** with PostgreSQL, Tokio and rustls. Use the same version as the module so both see the same transaction type.

[`Cargo.toml`](../examples/host/Cargo.toml):

```toml
axum = { version = "0.8.9", default-features = false, features = ["http1", "json", "tokio"] }
chrono = "0.4.44"
# ...
serde = { version = "1.0", features = ["derive"] }
# ...
sqlx = { version = "0.9.1", default-features = false, features = ["chrono", "macros", "migrate", "postgres", "runtime-tokio", "tls-rustls-aws-lc-rs", "uuid"] }
thiserror = "2.0"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread", "sync"] }
# ...
uuid = { version = "1.21", features = ["serde", "v7"] }
```

The [host workspace](../examples/host/Cargo.toml) uses local paths to the auth crates.
In a separate project, use the same Git source for all auth crates. Commit the
resolved `Cargo.lock`. The verifier has its own repository and release tag.

```sh
cargo add oxi-auth-core --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth --tag v1.0.0
cargo add oxi-auth-pg --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth --tag v1.0.0
cargo add oxi-auth-providers --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth --tag v1.0.0
cargo add oxi-auth-axum --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth --tag v1.0.0
```

Only add these dependencies if you use the corresponding sections.

```sh
# For a host that lends its own tenant transactions (section 12)
cargo add oxi-auth-rls --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth --tag v1.0.0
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

Run `cargo build` in the new package. Below, `pedal` means `./target/debug/pedal`. To run the checked-in example instead, use `cargo build --locked --manifest-path examples/host/Cargo.toml -p pedal` from the repository root and `./examples/host/target/debug/pedal`.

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

**Roles.** Create an empty database with a dedicated owner and two separate runtime logins, `pedal_app` and `pedal_staff_identity`. All three need `NOSUPERUSER NOBYPASSRLS`. Keep the runtime logins free of ownership and role creation rights. Run `pedal roles` and have the database administrator execute the SQL it prints once before migrating.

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

**Migrations.** Supply the owner's connection URL as `PEDAL_OWNER_DATABASE_URL` only to `pedal migrate`. Run it before every release. The module has its own journal in its own schema. Put it before your own migrations if your tables refer to its people.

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

**Connect.** For `pedal found` and `pedal serve`, set `PEDAL_DATABASE_URL` for `pedal_app` and `PEDAL_STAFF_IDENTITY_DATABASE_URL` for `pedal_staff_identity` on the same database. Inject connection URLs privately and use `sslmode=verify-full` with a trusted CA over TCP. The application refuses to start when a migration is missing or a right in the database is wrong, and the error names it.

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

**The module opens pools of its own.** It takes only the login from yours. Some of its work runs in a transaction of its own. If both shared one pool, a request that already holds a connection would wait for a second one, and a few such requests would stop everything. Budget 12 connections for riders and 22 for staff (each schema adds two dedicated connections), plus your own pool and room for a second instance during upgrades.

## 4. Create the organization and its places

An organization is the root of a tree of places. You choose the ids, so a branch and its place can share one. Pedal is one company, and its branches are places.

**Temporary local test with synthetic data only.** Skip collection. Use `crates/oxi-auth-providers/testdata/breached-test.bin` from the same Git revision as your dependencies. From the package in section 2, Cargo can locate that exact checkout using `Cargo.lock`. Run this with Python 3 in the test shell.

```sh
PEDAL_BREACH_FILE=$(cargo metadata --locked --format-version 1 | python3 -c '
import json, pathlib, sys
provider, = (p for p in json.load(sys.stdin)["packages"] if p["name"] == "oxi-auth-providers")
print(pathlib.Path(provider["manifest_path"]).parent / "testdata" / "breached-test.bin")
') && test -r "$PEDAL_BREACH_FILE" && export PEDAL_BREACH_FILE
```

If the command fails, stop. Keep this path for both `pedal found` and `pedal serve` in that shell. The tiny list exercises the real `PasswordGate` but offers no protection for real users. Discard the test environment afterwards.

**Prebuilt production filter.** Ask your deployment team for `breached.bin` and its signed manifest from the private artifact store. Use the filter for this release's [file format](../crates/oxi-auth-providers/src/breached/README.md). A sign-in-only application still needs `PasswordGate`. The file is loaded at startup and password lookups stay local.

1. Verify the manifest signature with a trusted public key obtained independently. Check the source, collector revision, collection date and threshold against your deployment policy. Compare the SHA-256 of the **entire file** with the signed file digest.
2. Run `oxi-auth-server breach-file check --file /data/breached.bin` on the delivered file. Require success and `breached_passwords.list` equal to `production`. The command also succeeds on a valid test file. The reported `breached_passwords.sha256` covers the file before the final 32 checksum bytes. It detects corruption but cannot authenticate the source.
3. Stop on any mismatch. Mount the verified file read-only. Set `PEDAL_BREACH_FILE` to its local path for both `found` and `serve`, or `OXI_AUTH_BREACH_FILE` for the standalone server. For an embedded deployment, check `breached.info().kind` against `BreachListKind::Production` before passing the opened file to the gate. Never deploy the test list.

**If you build the filter yourself**, use a separate collection host with a private writable directory. From the same auth checkout, run the commands below. Collection can take hours.

```sh
cargo build --locked -p oxi-auth-server
"${CARGO_TARGET_DIR:-target}/debug/oxi-auth-server" breach-file collect --work-dir /data/parts --out /data/breached.bin
"${CARGO_TARGET_DIR:-target}/debug/oxi-auth-server" breach-file check --file /data/breached.bin
```

Sign a manifest with the full file digest and the collection details, then follow the same verification steps before deployment. A lookup error must stop password enrollment.

**Create the first owner.** Generate a UUID once and save it as `PEDAL_COMPANY_ID`. Keep the same value for retries and `pedal serve`. Set these three inputs only for [`pedal found`](../examples/host/pedal/src/found.rs).

- `PEDAL_FIRST_OWNER_EMAIL` must be an address you have already verified. Pedal trusts it as proved.
- `PEDAL_FIRST_OWNER_NAME` is the display name.
- `PEDAL_FIRST_OWNER_PASSWORD_FILE` points to a private file containing a fresh password.

Run `pedal found` once and remove the password file after use. The command checks the inputs and password before writing to either schema.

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

**Prove the address first.** Once the routes in section 6 are running, send JSON from the same HTTPS origin. In Pedal, `...` stands for `/auth/riders`.

Browsers supply the origin and host. For an in-process Tower test that sends `Origin: https://pedal.example`, also set `Host: pedal.example` and `Content-Type: application/json`. Include the same port in both headers if it differs from the HTTPS default. A missing or mismatched host can cause `403 cross_site_request`. Preserve the original host through the proxy.

1. `POST .../v1/auth/email-otp/start` with `tenant_id`, `email`, and the purpose `address_validation`. A code goes to the address, and the answer returns `challenge_id`.
2. `POST .../v1/auth/email-otp/verify` with `challenge_id`, `purpose` (`address_validation`), and `code`. The answer has `address_proof`, or `existing_account: true` when the address already has an owner. Then offer to sign in. When an imported account from an older system waits under an unproved address, the answer carries `older_account: true` alongside `address_proof`: offer either signing in with the older password or creating a new account.
3. Send `POST /riders` with JSON fields `address_proof`, `name`, `password` and `height_cm` (80 to 230). A 201 returns `person_id` and `height_cm`. Sign in separately in section 7.

**Unproved addresses moved from an older system.** If a person signs in with `POST .../v1/auth/login` using an imported address that was never proved (`awaits_proof`) and gives the right password, the server opens no session yet: it sends a one-time code to that address and answers `403` with `error: "address_proof_required"` and `challenge_id`. A wrong password still answers `401 invalid_credentials` without sending mail. Show a code input screen, verify the code with `POST .../v1/auth/email-otp/verify` (`purpose: "address_validation"`), and then repeat `POST .../v1/auth/login` with the same password. If the server responds with 202 and `mfa_required: true`, complete the second step in section 6 before using the session.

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

### Prepare the router inputs

Set `PEDAL_SECRETS_DIR` to a private memory-backed directory outside the repository and image. Render four files from your secret store, readable only by the service. Keep the same values across restarts and replicas of each router.

| Router | KeyFile JSON | Plain text pseudonym salt |
|---|---|---|
| Riders | `riders-keys.json` | `riders-salt` |
| Staff | `staff-keys.json` | `staff-salt` |

In each new key file, replace every placeholder with a separate 32-byte value from a cryptographically secure random generator, encoded as 64 hex digits. Use distinct key IDs for each purpose and router. This first-start template uses the default EdDSA signing algorithm.

```json
{
  "access_jwt":   { "active_kid": "riders-access-1", "active_seed_hex": "<access_jwt>" },
  "id_jwt":       { "active_kid": "riders-id-1",     "active_seed_hex": "<id_jwt>" },
  "sealing_keys": { "active_key_id": "riders-seal-1",    "active_key_hex": "<sealing_keys>" },
  "refresh_keys": { "active_key_id": "riders-refresh-1", "active_key_hex": "<refresh_keys>" }
}
```

For staff, change the `riders-` IDs to `staff-` and generate all four values independently. Generate each salt the same way, independently of the keys. Store just the hex text (minimum 16 characters after trimming). Never rotate a pseudonym salt. Keep secrets out of logs and command lines.

Both `found` and `serve` build the same password gate from the local filter in section 4. Here `env` reads a required variable and fails if it is absent.

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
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

// ...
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
// ...
fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}
```

Set the remaining inputs for `pedal serve` before building the two routers.

- Set `PEDAL_ORIGIN` to your public HTTPS origin without a path or trailing slash and `PEDAL_HOST` to its bare domain, for example `https://pedal.example` and `pedal.example`. Keep the domain stable for passkeys.
- Bind `PEDAL_BIND` to a private listener such as `127.0.0.1:3000`. Pedal trusts a TLS proxy on `127.0.0.1`. Restrict access to that proxy, preserve `Host` and the route prefixes, and overwrite incoming `X-Forwarded-For` with the client address.
- Set `PEDAL_MAIL_HOST`, `PEDAL_MAIL_USER` and `PEDAL_MAIL_PASSWORD` privately for SMTP over TLS 1.3 on port 465. Authorize `hello@` followed by your host as the sender. Section 9 defines the mail templates.

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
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
```

### Build and nest the routers

The two routers share an address. Each has its own path, cookie and secrets.

[`pedal/src/auth.rs`](../examples/host/pedal/src/auth.rs):

```rust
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
```

Embed the router with the `AuthSetup` + `AuthBuilder` + `build_auth_routes` contract. `AuthRouterState::builder` takes an `AuthSetup` containing only what your project knows; leaving a field out does not compile. Everything else on `AuthBuilder` has a safe default and a method to change it (`trusted_proxies`, `people_rules`, `mail_sender`, `sign_in_rules`, `attempts`, `consent_policy`, `merge_policy`).

Two named `SignInRules` presets cover common deployments:
- `SignInRules::general` (the default): email code and password as primary sign-in methods, with optional Passkey (`passkey_is_required_once_added = false`) and external providers.
- `SignInRules::staff_admin` disables remembered-device sign-in. Staff with a password and verified email but no stronger factor must use both on every sign-in. After TOTP enrollment, a password requires TOTP or a recovery code. An enabled passkey can complete sign-in on its own. An email code cannot replace an enrolled strong factor.

[`pedal/src/auth.rs`](../examples/host/pedal/src/auth.rs):

```rust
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
```

- **The public address includes the prefix**, `https://pedal.example/auth/riders`. The tokens name it as their issuer and audience.
- **Two routers on one address need two cookie names.** With one name, signing in as a rider signs the employee out.
- **`follow` comes last.** Before it no key signs anything: the database decides which one may. Afterwards the keys keep up with other copies of your application, and `SIGHUP` reads the file again.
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

Before binding, start the background tasks below and the couriers in section 9 (keep `running` alive). Serve with the client address so each client has its own attempt count.

[`pedal/src/main.rs`](../examples/host/pedal/src/main.rs):

```rust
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

### Sign in as the first owner

Run `pedal serve` with the same company UUID, runtime logins and breach file as `found`. Check that `GET /readyz` returns 200. From the same HTTPS origin, send JSON with `Content-Type: application/json` and keep the browser cookies.

1. `POST /auth/staff/v1/auth/login` with `tenant_id` (the saved company UUID), `identifier` (the owner's email) and `password`. Expect 202 with `mfa_required: true`, `mfa_challenge_id` and `email_code` among the methods. The owner requires a second factor.
2. `POST /auth/staff/v1/auth/mfa/email/start` with that `mfa_challenge_id`. Keep the returned `email_challenge_id`.
3. `POST /auth/staff/v1/auth/mfa/complete` with both IDs as `mfa_challenge_id` and `email_challenge_id`, plus the emailed code as `email_code`. Expect 200 with `access_token` and `person_id` (full session fields in section 7).
4. Send `GET /auth/staff/v1/auth/me` with `Authorization: Bearer <access_token>`. Expect 200 with `person.person_id` matching `person_id` from the previous response. Keep codes and tokens out of logs.

### Email sign-in at several places

Use one configured place per office. Start a fresh sign-in at each office and finish it there. Keep the two challenge IDs with the site that requested them. Each MFA email code belongs to that sign-in and place. Host aliases pointing to one place share its allowance. A site with no specific place uses the organization root.

If the imported address was unverified, confirm it once before the first sign-in. That letter has its own purpose and does not satisfy MFA. With email as the required second factor, two consecutive visits to each of six places take one address letter and twelve MFA letters. With fresh counters and a correct code on each visit, the second round needs no delay.

| Source for one email address | MFA sends per place | Unanswered MFA sends across all places |
| --- | --- | --- |
| Unrecognized device, by client IP | 3 in 15 minutes and 5 in 24 hours | 3 in 15 minutes and 5 in 24 hours |
| Recognized device, by device ID | 5 in 15 minutes | 5 in 15 minutes |

Redeeming a code releases one unanswered send for its original source. The send still counts at that place and against the person's 50 MFA letters in 24 hours across all devices. Address limits also apply across places, with 50 letters in 24 hours for recognized devices together and 50 for unrecognized devices together. Network request limits and failed verification counts still apply.

On `429 rate_limited`, follow [the retry rules](refusals.md#email-delivery-and-verification). When upgrading from a build that issued codes without a sign-in binding, restart unfinished email sign-ins on the new build.

### One sign-in for six places

On one host, select a branch in the application and use its ID in every permission check and query as in section 8. For different hosts, the embedded [Pedal example](../examples/host/pedal/src/site_switch.rs) keeps one browser session on the server. Each host has its own opaque browser handle. The project supplies the HTTP routes. The standalone service exposes no site switch endpoint.

**Register the sites.** Set the staff builder's `sites` to the result of `staff_sites` with six existing branch UUIDs in stable order. Use one staff state, database and session store. Keep riders separate. Only exact registered HTTPS origins with a fixed organization and place qualify. Resolve origins from the actual request and trusted server configuration.

[`pedal/src/site_switch.rs`](../examples/host/pedal/src/site_switch.rs):

```rust
pub fn staff_sites(company: Uuid, branches: [Uuid; 6]) -> AuthResult<Sites> {
    let mut sites = Vec::new();
    for (number, branch) in branches.into_iter().enumerate() {
        let origin = format!("https://branch-{number}.example");
        sites.push(Site::new(&origin)?.of_place(company, branch));
    }
    Sites::new(sites)
}
```

**After sign-in.** Complete normal staff login and MFA. Call the example's `attach` with the verified employee. Never take the login identifiers from the browser. Keep the returned `SitePass` behind a new random host-only handle. Store one token pair per session and serialize rotation and logout under a shared lock. Refresh only at the original origin.

**From A to B.** Use a fixed landing page and keep the return path on the server. Only allow application paths. Initiate the visit from an authenticated, CSRF-protected action on A. Associate the pending request with this browser, the session and B. The destination also needs a fresh secret per visit, following the [S256 binding pattern](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1).

1. On B, start an `Arrival`. Keep it briefly on B behind a random, single-use browser handle. Bind its challenge to the original pending request on the server. Never let an unrelated browser choose a challenge for A's session.
2. On A, verify the source handle and pending request. Call `leave` with the current pass, actual origin, registered destination and challenge. Both places must grant `bikes.view`. The code expires after **45 seconds**. Pass only the code in the destination page's URL fragment. Keep credentials, codes and verifiers out of query strings, logs, referrers and third-party scripts.
3. On B, load the fixed landing page, remove the fragment from browser history immediately and submit the code in a same-origin POST. Use no-store responses, a strict referrer policy and CSRF checks. Keep each cookie host-only, `Secure`, `HttpOnly` and `SameSite=Strict`. The landing page must work without the cookie on the first cross-site navigation.
4. Resolve and remove B's pending arrival using the local browser handle. Call `finish`. PostgreSQL consumes the code once. Oxi rechecks both places, the membership and the original session. Under the shared lock match the session, person, membership and organization to the live login. If it is gone, refuse the visit. Issue B's local handle only after all checks pass.

[`pedal/src/site_switch.rs`](../examples/host/pedal/src/site_switch.rs):

```rust
pub async fn leave(
    auth: &AuthRouterState,
    current: &SitePass,
    actual_origin: &str,
    destination: &str,
    challenge: &str,
) -> AuthResult<SecretString> {
    SiteSwitch::new(auth, BIKES_VIEW)
        .issue(current, actual_origin, destination, challenge)
        .await
}
```

**Every operation.** Call `check` with the local pass, actual origin and operation permission. Keep application checks in place and filter queries by the authorized branch. For writes, also require both permissions inside the transaction as in section 8. The pass supplies no step-up. Obtain any required confirmation separately at the destination. To move again, repeat the exchange with a new code.

**Exit.** Log out the shared session at the original origin and remove all local handles and pending visits for that session. Revocation, a locked session or a missing login blocks every handle. Losing a permission at one branch blocks that branch without changing permissions elsewhere. DPoP-bound, exchanged and app sessions cannot be attached. Custom stores must implement `check_browser_session_at` to opt in.

Run `cargo test --locked -p oxi-auth-axum --test http_integration -- site_switch` for the [six-place flow](../crates/oxi-auth-axum/tests/rooms/site_switch.rs) on PostgreSQL.

## 7. Protect your own routes

### Sign in and read a rider profile

After section 5, send `POST /auth/riders/v1/auth/login` from the same HTTPS origin with `Content-Type: application/json`. Use `PEDAL_COMPANY_ID` for the tenant and the email proved at sign-up as the identifier.

```json
{
  "tenant_id": "<company UUID>",
  "identifier": "<rider email>",
  "password": "<password>"
}
```

For a new rider, expect 200 with `access_token`, `token_type` (`Bearer`), `expires_in_secs`, `session_id`, `tenant_id`, `place_id`, `membership_id` and `person_id`. A browser keeps the refresh token in an HttpOnly cookie. A 202 means another step is required before you have a session.

Send `GET /riders/me` with `Authorization: Bearer <access_token>` using the returned access token. Expect 200 with the same `person_id` and `height_cm` as at sign-up. An invalid token gets 401. Keep the token in memory and out of URLs and logs.

### Check the session in your handler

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
