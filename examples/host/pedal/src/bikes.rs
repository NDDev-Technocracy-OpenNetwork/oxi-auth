//! Bikes at a branch. Only an employee with the permission at this very branch hands them out.

use std::sync::Arc;

use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use oxi_auth_axum::{AuthPrincipal, AuthRouterState, InteractiveUserExtractor, require_access};
use oxi_auth_core::AuthError;
use oxi_auth_core::people::PersonNow;
use oxi_auth_core::rights::Confirmation;
use oxi_auth_pg::store::{hold_person_here, require};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::Database;
use crate::error::RentalError;
use crate::permissions::{BIKES_HAND_OUT, BIKES_VIEW};

/// What the routes of the staff need.
#[derive(Clone)]
pub struct Staff {
    pub db: Database,
    /// Sign-in of the staff.
    pub auth: Arc<AuthRouterState>,
}

impl FromRef<Staff> for Arc<AuthRouterState> {
    fn from_ref(staff: &Staff) -> Self {
        Arc::clone(&staff.auth)
    }
}

pub fn routes(staff: Staff) -> Router {
    Router::new()
        .route("/branches/{branch}/bikes", get(list_bikes))
        .route("/branches/{branch}/bikes/{bike}/rider", put(hand_out))
        .layer(staff.auth.cross_site().clone())
        .with_state(staff)
}

#[derive(Serialize)]
pub struct Bike {
    pub id: Uuid,
    pub rider_id: Option<Uuid>,
}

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

#[derive(Deserialize)]
pub struct HandOut {
    pub rider_id: Uuid,
}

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
