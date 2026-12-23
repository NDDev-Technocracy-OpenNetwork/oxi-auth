//! PostgreSQL store of `oxi-auth`.
//!
//! - [`AuthDb`] opens transactions: its own, and nested ones inside a transaction of the project.
//! - [`IsolationRule`] says how rows of different organizations are kept apart.
//! - [`migrate`] brings the schema, rights, and row rules up to date.
//! - [`TABLES`] is the registry all rights and checks are derived from.
//! - [`PgAuthStore`] implements the store ports of `oxi-auth-core`.
//!
//! A login of the application sees nothing by itself. Each transaction switches to one of two
//! roles that cannot log in, and only until its end.

#[cfg(test)]
#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

mod catalog;
mod courier;
mod db;
mod functions;
mod migrate;
mod organization;
mod pools;
mod refusals;
mod rls;
mod schema;
pub mod store;
mod verify;

pub use courier::BackgroundConfig;
pub use db::{AuthDb, AuthTx, Identity, Tenant};
pub use migrate::{DEFAULT_LOCK_WAIT, MigrationReport, keep_audit_months, migrate};
pub use pools::{AuthPools, OwnPool};
pub use rls::{IsolationRule, SchemaName};
pub use schema::{Columns, FUNCTIONS, Function, Rights, Rows, TABLES, Table};
pub use store::{AuditRotation, PgAuthStore, RewrapReport};

#[cfg(test)]
#[path = "../tests/database/mod.rs"]
pub mod database_tests;
