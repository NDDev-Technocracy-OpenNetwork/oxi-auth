use axum::http::StatusCode;
use serde_json::json;

use crate::support::Rental;

const EMAIL: &str = "aizhan@example.org";

#[tokio::test]
async fn a_rider_and_the_profile_appear_together() {
    let rental = Rental::open().await;
    let (status, rider) = rental.sign_up(EMAIL, 168).await;
    assert_eq!(status, StatusCode::CREATED, "{rider}");
    let height: i16 = sqlx::query_scalar(
        "SELECT r.height_cm FROM rider_profile r
         JOIN auth_rider.person p ON p.id = r.person_id
         JOIN auth_rider.membership m ON m.person_id = p.id
         WHERE p.id = $1::text::uuid AND p.display_name = 'Aizhan' AND m.tenant_id = $2",
    )
    .bind(rider["person_id"].as_str().unwrap())
    .bind(rental.company)
    .fetch_one(&rental.superuser)
    .await
    .unwrap();
    assert_eq!(height, 168);
    assert_eq!(rental.count("auth_staff.person").await, 0);
}

/// The rider corrects the form and sends it again: the failed attempt has not used up the proof.
#[tokio::test]
async fn a_refused_profile_leaves_no_person() {
    let rental = Rental::open().await;
    let proof = rental.prove(EMAIL).await;
    let (status, _) = rental.sign_up_with(&proof, 20).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    for table in [
        "auth_rider.person",
        "auth_rider.contact",
        "auth_rider.membership",
        "auth_rider.password_credential",
        "rider_profile",
    ] {
        assert_eq!(rental.count(table).await, 0, "{table}");
    }
    let (status, rider) = rental.sign_up_with(&proof, 168).await;
    assert_eq!(status, StatusCode::CREATED, "{rider}");
}

#[tokio::test]
async fn nobody_signs_up_with_an_address_they_have_not_proved() {
    let rental = Rental::open().await;
    let (status, answer) = rental.sign_up_with("made up", 168).await;
    assert!(status.is_client_error(), "{status} {answer}");
    let proof = rental.prove(EMAIL).await;
    let (status, _) = rental.sign_up_with(&proof, 168).await;
    assert_eq!(status, StatusCode::CREATED);
    // The proof works once, and the address has an owner now, so there is no second one.
    let (status, answer) = rental.sign_up_with(&proof, 168).await;
    assert!(status.is_client_error(), "{status} {answer}");
    assert_eq!(rental.prove(EMAIL).await, "");
    assert_eq!(rental.count("rider_profile").await, 1);
}

#[tokio::test]
async fn a_password_made_of_the_address_is_refused() {
    let rental = Rental::open().await;
    let address = "dauren.k@example.org";
    let rider = json!({
        "address_proof": rental.prove(address).await,
        "name": "Aizhan",
        "password": address,
        "height_cm": 168,
    });
    let (status, answer) = rental.post("/riders", rider).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        answer["error"], "password_too_simple_identifier",
        "{answer}"
    );
}
