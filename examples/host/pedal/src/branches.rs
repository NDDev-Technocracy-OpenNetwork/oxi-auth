//! The company and its branches. In the module they are an organization and its places.

use chrono::Utc;
use oxi_auth_core::ports::{ByServer, NewOrganization, PlaceSpec, PlaceStore};
use oxi_auth_pg::store::put_places;
use uuid::Uuid;

use crate::database::Database;
use crate::error::RentalError;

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
