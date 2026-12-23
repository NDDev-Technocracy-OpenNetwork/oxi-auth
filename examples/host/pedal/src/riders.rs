//! Riders: the person belongs to the module, the profile to the rental.

use std::sync::Arc;

use axum::extract::{FromRef, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use oxi_auth_axum::{AuthRouterState, InteractiveUserExtractor};
use oxi_auth_core::one_time::read_address_proof;
use oxi_auth_core::password::PasswordEnrollmentContext;
use oxi_auth_core::people::{NewContact, NewMembership, NewName, NewPerson};
use oxi_auth_core::ports::AsyncPasswordHasher;
use oxi_auth_core::secret::SecretString;
use oxi_auth_pg::store::{create_member, redeem_address_proof};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::Database;
use crate::error::RentalError;

/// What the routes of riders need.
#[derive(Clone)]
pub struct Riders {
    pub db: Database,
    pub company: Uuid,
    /// Sign-in of riders. The rental takes the rules for passwords from it.
    pub auth: Arc<AuthRouterState>,
}

/// Lets the module check a rider in the routes of the rental.
impl FromRef<Riders> for Arc<AuthRouterState> {
    fn from_ref(riders: &Riders) -> Self {
        Arc::clone(&riders.auth)
    }
}

#[derive(Deserialize)]
pub struct NewRider {
    /// The page has it from the sign-in routes, after the rider typed the code from the letter.
    pub address_proof: String,
    pub name: String,
    pub password: SecretString,
    pub height_cm: i16,
}

#[derive(Serialize)]
pub struct Rider {
    pub person_id: Uuid,
    pub height_cm: i16,
}

pub fn routes(riders: Riders) -> Router {
    Router::new()
        .route("/riders", post(sign_up))
        .route("/riders/me", get(own_profile))
        // The routes of the module have this protection already, those of a project ask for it.
        .layer(riders.auth.cross_site().clone())
        .with_state(riders)
}

async fn sign_up(
    State(riders): State<Riders>,
    Json(rider): Json<NewRider>,
) -> Result<(StatusCode, Json<Rider>), RentalError> {
    let rider = riders.sign_up(rider).await?;
    Ok((StatusCode::CREATED, Json(rider)))
}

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

impl Riders {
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
}
