use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use oxi_auth_core::contact::Email;
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::PeopleStore;
use oxi_auth_verify::{KeySet, TokenVerifier};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::support::{PASSWORD, Rental};

/// The service has no database. It gets the public keys and answers who is calling.
#[tokio::test]
async fn a_separate_service_knows_who_is_calling() {
    let rental = Rental::open().await;
    let (_, rider) = rental.sign_up("aizhan@example.org", 168).await;
    let token = token(&rental, "riders").await;
    let rental = &rental;
    let service = async |kind: &str, audience: &str| {
        let audience = format!("https://pedal.example/auth/{audience}");
        let issuer = format!("https://pedal.example/auth/{kind}");
        let path = format!("/auth/{kind}/.well-known/jwks.json");
        let keys = rental.get(&path, "").await.1.to_string();
        let policy = trails::policy(&issuer, &audience, &rental.company.to_string()).unwrap();
        let keys = KeySet::from_json(keys.as_bytes()).unwrap();
        trails::routes(TokenVerifier::with_key_set(policy, keys))
    };
    let ask = |service: axum::Router| {
        let request = Request::get("/trails/greeting")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        service.oneshot(request)
    };
    let answer = ask(service("riders", "riders").await).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let expected = format!("rider {}", rider["person_id"].as_str().unwrap());
    assert_eq!(body, expected.as_bytes());
    // Keep the issuer and tenant correct and change only the expected audience.
    let answer = ask(service("riders", "staff").await).await.unwrap();
    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    // The service of the staff refuses the same token.
    let answer = ask(service("staff", "staff").await).await.unwrap();
    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
}

/// Sign in with the password and return the access token.
async fn token(rental: &Rental, kind: &str) -> String {
    let (status, answer) = login(rental, kind).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer["access_token"].as_str().unwrap().to_owned()
}

async fn login(rental: &Rental, kind: &str) -> (StatusCode, Value) {
    let body = json!({
        "tenant_id": rental.company,
        "identifier": "aizhan@example.org",
        "password": PASSWORD,
    });
    rental
        .post(&format!("/auth/{kind}/v1/auth/login"), body)
        .await
}

#[tokio::test]
async fn a_rider_signs_in_and_reads_the_own_profile() {
    let rental = Rental::open().await;
    rental.sign_up("aizhan@example.org", 168).await;
    let token = token(&rental, "riders").await;
    let (status, profile) = rental.get("/riders/me", &token).await;
    assert_eq!(status, StatusCode::OK, "{profile}");
    assert_eq!(profile["height_cm"], 168);
    let (status, _) = rental.get("/riders/me", "nonsense").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn riders_and_staff_are_strangers_to_each_other() {
    let rental = Rental::open().await;
    rental.sign_up("aizhan@example.org", 168).await;
    // The same address belongs to somebody else among the staff.
    let person = NewPerson {
        contacts: vec![NewContact::imported(
            Email::parse("aizhan@example.org").unwrap().into(),
            chrono::Utc::now(),
        )],
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: rental.company,
        requires_second_factor: false,
        role: None,
    };
    let employee = rental
        .db
        .staff
        .create_member(person, membership, chrono::Utc::now())
        .await
        .unwrap();

    // The password of the rider does not open the staff room, nor does the token.
    let (status, _) = login(&rental, "staff").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let token = token(&rental, "riders").await;
    let (status, me) = rental.get("/auth/riders/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_ne!(me["person_id"], employee.person_id.to_string());
    let (status, _) = rental.get("/auth/staff/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_page_of_another_site_cannot_change_anything() {
    let rental = Rental::open().await;
    for path in ["/riders", "/auth/riders/v1/auth/login"] {
        let request = Request::post(path)
            .header("host", "pedal.example")
            .header("origin", "https://elsewhere.example")
            .header("sec-fetch-site", "cross-site")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (status, answer) = rental.send(request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(answer["error"], "cross_site_request", "{path}");
    }
}
