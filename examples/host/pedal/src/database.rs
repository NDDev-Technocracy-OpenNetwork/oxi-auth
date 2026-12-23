//! One database: the tables of the rental, and a copy of the module for each kind of people.

use std::sync::Arc;

use oxi_auth_core::AuthResult;
use oxi_auth_pg::{AuthDb, AuthPools, DEFAULT_LOCK_WAIT, IsolationRule, PgAuthStore, SchemaName};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};

use crate::error::RentalError;
use crate::permissions;

/// The login of the application, for the tables of the rental and for both copies of the module.
pub const APP_LOGIN: &str = "pedal_app";
/// The login that finds staff by their address and checks how they sign in.
pub const STAFF_IDENTITY_LOGIN: &str = "pedal_staff_identity";

/// Riders and staff never meet: another schema, other database roles.
pub fn riders() -> AuthResult<(SchemaName, IsolationRule)> {
    Ok((
        SchemaName::new("auth_rider")?,
        IsolationRule::new("auth_rider_tenant", "auth_rider_identity")?,
    ))
}

pub fn staff() -> AuthResult<(SchemaName, IsolationRule)> {
    Ok((
        SchemaName::new("auth_staff")?,
        IsolationRule::new("auth_staff_tenant", "auth_staff_identity")?,
    ))
}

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

/// What the running application works with.
#[derive(Debug, Clone)]
pub struct Database {
    pub rental: PgPool,
    pub riders: PgAuthStore,
    pub staff: PgAuthStore,
}

/// Connections of one copy of the module. Some of its work runs in a transaction of its own, so it
/// never shares a pool with the rental: requests would wait for each other's connections.
const MODULE_CONNECTIONS: u32 = 10;

impl Database {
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
}
