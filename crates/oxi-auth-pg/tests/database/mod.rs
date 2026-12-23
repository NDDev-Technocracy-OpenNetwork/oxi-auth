//! Tests on a real PostgreSQL 19.
//!
//! They are part of the workspace test binary because they look at transactions from the inside. One
//! container serves all of them, and every test gets its own database.

mod access;
mod access_keys;
mod audit;
mod backup_restore;
mod columns;
mod consents;
mod contacts;
// Public for the same reason as `rights`.
pub mod delegations;
mod erasure;
mod external;
mod factors;
mod grants;
mod hold;
mod import;
mod import_scale;
mod invitations;
mod isolation;
mod letters;
mod loan;
mod locks_and_rls;
mod logins;
mod management;
// Public for the same reason as `random_rights`.
pub mod merges;
mod migrations_contract;
mod nested;
mod older_sessions;
mod one_time;
mod organization;
mod parts;
mod people;
mod pool_resilience;
// Public like everything in it: it brings the test worlds of `oxi-auth-core` and uses a part.
pub mod random_rights;
mod recovery;
mod releases;
mod right_plans;
mod rights;
mod scale;
mod schemas;
mod sessions;
mod storm;
mod support;
mod templates;
mod trusted_places;
