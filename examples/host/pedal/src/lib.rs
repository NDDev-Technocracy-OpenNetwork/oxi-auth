//! Pedal, an invented bicycle rental with branches.
//!
//! It exists to connect `oxi-auth` the way a stranger does: `docs/connect.md` quotes this code.
//!
//! # Step-up confirmation on a project permission
//!
//! ```no_run
//! use std::sync::Arc;
//! use oxi_auth_axum::AuthRouterState;
//! use oxi_auth_core::principal::InteractiveUser;
//! use oxi_auth_core::rights::{ConfirmationRule, Performer, PermissionSpec, Scope};
//! use oxi_auth_pg::AuthDb;
//! use oxi_auth_pg::store::require;
//! use uuid::Uuid;
//!
//! async fn check_sensitive_action(
//!     auth: &Arc<AuthRouterState>,
//!     db: &AuthDb,
//!     pool: &sqlx::PgPool,
//!     employee: &InteractiveUser,
//!     branch: Uuid,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!     let _spec = PermissionSpec {
//!         code: "bikes.write_off".to_owned(),
//!         scope: Scope::Place,
//!         implies: Vec::new(),
//!         confirmation: ConfirmationRule::Person,
//!         performers: vec![Performer::Person],
//!     };
//!     let confirmation = oxi_auth_axum::confirmation_of(auth, employee).await?;
//!     let mut tx = pool.begin().await?;
//!     db.in_tenant(&mut tx, employee.tenant_id, async |module| {
//!         require(module, employee.person_id, "bikes.write_off", branch, confirmation).await
//!     })
//!     .await?;
//!     tx.commit().await?;
//!     Ok(())
//! }
//! ```

pub mod auth;
pub mod bikes;
pub mod branches;
pub mod database;
pub mod error;
pub mod mail;
pub mod permissions;
pub mod riders;
pub mod site_switch;
pub mod staff;
