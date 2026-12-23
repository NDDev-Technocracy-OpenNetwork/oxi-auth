use axum::body::Body;
use axum::http::{Request, StatusCode};
use oxi_auth_core::contact::Email;
use oxi_auth_core::password::PasswordEnrollmentContext;
use oxi_auth_core::people::{Member, NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{
    Actor, AsyncPasswordHasher, NewAssignment, PeopleStore, RoleHolder, RoleStore,
};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::secret::SecretString;
use pedal::branches::open_branch;
use pedal::permissions::{BIKES_HAND_OUT, BIKES_VIEW, MECHANIC_NAME, VIEWER_NAME};
use pedal::staff::first_owner;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::Rental;

const PASSWORD: &str = "silver compass under granite";

/// An employee without a role, and the access token.
async fn employee(rental: &Rental) -> (Member, String) {
    let auth = &rental.staff_auth;
    let context = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: Vec::new(),
    };
    let password = SecretString::new(PASSWORD);
    let admitted = auth
        .password_gate()
        .admit(&password, &context)
        .await
        .unwrap();
    let hash = auth.password_hasher().hash_new_password(admitted).await;
    let now = chrono::Utc::now();
    let address = Email::parse("timur@example.org").unwrap().into();
    let person = NewPerson {
        contacts: vec![NewContact::imported(address, now)],
        password_hash: Some(SecretString::new(hash.unwrap())),
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: rental.company,
        requires_second_factor: false,
        role: None,
    };
    let staff = &rental.db.staff;
    let member = staff.create_member(person, membership, now).await.unwrap();
    let body = json!({
        "tenant_id": rental.company,
        "identifier": "timur@example.org",
        "password": PASSWORD,
    });
    let (status, answer) = rental.post("/auth/staff/v1/auth/login", body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    (member, answer["access_token"].as_str().unwrap().to_owned())
}

async fn bike_at(rental: &Rental, branch: Uuid) -> (Uuid, Uuid) {
    let bike = Uuid::now_v7();
    sqlx::query("INSERT INTO bike (id, branch_id) VALUES ($1, $2)")
        .bind(bike)
        .bind(branch)
        .execute(&rental.db.rental)
        .await
        .unwrap();
    (branch, bike)
}

#[tokio::test]
async fn a_role_at_one_branch_does_not_open_another() {
    let rental = Rental::open().await;
    let company = rental.company;
    let (_, rider) = rental.sign_up("aizhan@example.org", 168).await;
    let here = open_branch(&rental.db, company, "Riverside").await.unwrap();
    let there = open_branch(&rental.db, company, "Station").await.unwrap();
    let (here_bike, there_bike) = (bike_at(&rental, here).await, bike_at(&rental, there).await);
    let (mechanic, token) = employee(&rental).await;

    let hand_out = async |(branch, bike): (Uuid, Uuid)| -> (StatusCode, Value) {
        let request = Request::put(format!("/branches/{branch}/bikes/{bike}/rider"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "rider_id": rider["person_id"] }).to_string(),
            ));
        rental.send(request.unwrap()).await
    };
    let (status, answer) = hand_out(here_bike).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(answer["error"], "permission_missing", "{answer}");

    let (status, answer) = rental.get(&format!("/branches/{here}/bikes"), &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(answer["error"], "permission_missing", "{answer}");

    let gate = rental.staff_auth.password_gate();
    let password = SecretString::new("nine quiet harbours in winter");
    let owner = first_owner(
        &rental.db,
        company,
        gate,
        "saule@example.org",
        "Saule",
        &password,
    )
    .await
    .unwrap();
    let actor = Actor {
        person_id: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let staff = &rental.db.staff;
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

    // Organizations can still define their own custom roles alongside template roles.
    let custom = staff
        .create_role(
            company,
            actor,
            "Shift Lead".to_owned(),
            vec![BIKES_HAND_OUT.to_owned()],
        )
        .await
        .unwrap();
    assert!(!custom.is_nil());

    assert_eq!(hand_out(there_bike).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        rental
            .get(&format!("/branches/{there}/bikes"), &token)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, bikes) = rental.get(&format!("/branches/{here}/bikes"), &token).await;
    assert_eq!(status, StatusCode::OK, "{bikes}");
    assert_eq!(bikes.as_array().unwrap().len(), 1);
    assert_eq!(bikes[0]["id"], here_bike.1.to_string());
    assert!(bikes[0]["rider_id"].is_null());

    assert_eq!(hand_out(here_bike).await.0, StatusCode::NO_CONTENT);
    let (status, bikes) = rental.get(&format!("/branches/{here}/bikes"), &token).await;
    assert_eq!(status, StatusCode::OK, "{bikes}");
    assert_eq!(bikes[0]["rider_id"], rider["person_id"]);
    // It is given already.
    assert_eq!(hand_out(here_bike).await.0, StatusCode::CONFLICT);
    let nowhere = (Uuid::now_v7(), here_bike.1);
    assert_eq!(hand_out(nowhere).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        rental
            .get(&format!("/branches/{}/bikes", nowhere.0), &token)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // An unknown rider is refused by `hold_person_here` before any row changes.
    let extra = bike_at(&rental, here).await;
    let unknown_rider = Request::put(format!("/branches/{}/bikes/{}/rider", extra.0, extra.1))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "rider_id": Uuid::now_v7() }).to_string(),
        ));
    assert_eq!(
        rental.send(unknown_rider.unwrap()).await.0,
        StatusCode::NOT_FOUND
    );

    // The same token, one request later.
    staff
        .revoke_assignment(company, actor, assignment)
        .await
        .unwrap();
    let another = bike_at(&rental, here).await;
    assert_eq!(hand_out(another).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        rental
            .get(&format!("/branches/{here}/bikes"), &token)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}
