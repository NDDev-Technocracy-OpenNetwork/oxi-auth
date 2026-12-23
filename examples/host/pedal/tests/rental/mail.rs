use std::collections::BTreeMap;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use oxi_auth_core::contact::Email;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::mail::{Mail, MailData, MailKind, MailPlace, MailRecipient};
use oxi_auth_core::password::PasswordEnrollmentContext;
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{AsyncPasswordHasher, CredentialStore, PeopleStore};
use oxi_auth_core::secret::SecretString;
use oxi_auth_providers::mail::{
    LetterCourier, MailServer, SenderAddress, SmtpEncryption, SmtpServer,
};
use pedal::mail;
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

use crate::support::{PASSWORD, Rental};

/// `preview` shows a letter without a mail server.
#[test]
fn a_branch_writes_in_the_words_of_the_rental() {
    let server = MailServer::Smtp(SmtpServer {
        host: "mail.pedal.example".to_owned(),
        port: 465,
        encryption: SmtpEncryption::Tls,
        hello_name: "pedal.example".to_owned(),
        username: "pedal".to_owned(),
        password: SecretString::new("only for this test"),
        trusted_ca_pem: None,
        timeout: Duration::from_secs(5),
        max_concurrent: 1,
        allow_legacy_tls12: false,
    });
    let address = |name: &str, address: &str| SenderAddress {
        name: name.to_owned(),
        address: address.to_owned(),
    };
    let (company, branch) = (Uuid::now_v7(), Uuid::now_v7());
    let riverside = (
        branch,
        address("Pedal Riverside", "riverside@pedal.example"),
    );
    let sender = mail::sender(
        server,
        address("Pedal", "hello@pedal.example"),
        BTreeMap::from([riverside]),
    )
    .unwrap();
    let letter = |place| Mail {
        id: Uuid::now_v7(),
        place,
        language: Some("en".parse().unwrap()),
        kind: MailKind::ADDRESS_CODE,
        recipient: MailRecipient::from_verified("aizhan@example.org"),
        data: MailData::new().text("code", "271828").number("minutes", 10),
    };
    let place = MailPlace::root(company);
    let of_company = sender.preview(&letter(place.clone())).unwrap();
    assert_eq!(of_company.subject, "Welcome to Pedal");
    assert!(of_company.text.contains("271828"));
    let of_branch = sender.preview(&letter(place.child(branch))).unwrap();
    assert_eq!(of_branch.subject, "Welcome to Pedal Riverside");
    assert_eq!(of_branch.from.address, "riverside@pedal.example");
}

/// Security letters wait in PostgreSQL until `LetterCourier` delivers them.
#[tokio::test]
async fn security_letters_go_out_through_the_courier() {
    let rental = Rental::open().await;
    let (_running, stop) = watch::channel(false);

    // Riders have `new_device_letters: false`, so even a second device does not queue an alert.
    let (_, rider) = rental.sign_up("aizhan@example.org", 168).await;
    let rider_login = json!({
        "tenant_id": rental.company,
        "identifier": "aizhan@example.org",
        "password": PASSWORD,
    });
    for _ in 0..2 {
        let body = rider_login.clone();
        let (status, answer) = rental.post("/auth/riders/v1/auth/login", body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    let rider_courier = LetterCourier::from_delivery(rental.rider_auth.letter_delivery())
        .in_time_zone("UTC")
        .unwrap();
    assert_eq!(rider_courier.deliver_due(&stop).await.unwrap(), 0);
    assert!(rental.letters.of_kind(&MailKind::SECURITY_ALERT).is_empty());

    // Changing a rider's password still queues a security alert for everybody.
    let new_password = SecretString::new("amber bridge across quiet steppe");
    let admitted = rental
        .rider_auth
        .password_gate()
        .admit(
            &new_password,
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: Vec::new(),
            },
        )
        .await
        .unwrap();
    let hash = rental
        .rider_auth
        .password_hasher()
        .hash_new_password(admitted)
        .await
        .unwrap();
    let rider_id: Uuid = rider["person_id"].as_str().unwrap().parse().unwrap();
    rental
        .db
        .riders
        .set_password(
            rider_id,
            SecretString::new(hash),
            false,
            &Occasion::at(Utc::now()),
        )
        .await
        .unwrap();
    assert_eq!(rider_courier.deliver_due(&stop).await.unwrap(), 1);
    let alerts = rental.letters.of_kind(&MailKind::SECURITY_ALERT);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].to, "aizhan@example.org");

    // Staff have `new_device_letters: true`, so a first sign-in from a new device queues an alert.
    let staff_pw = SecretString::new("silver compass under granite");
    let admitted = rental
        .staff_auth
        .password_gate()
        .admit(
            &staff_pw,
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: Vec::new(),
            },
        )
        .await
        .unwrap();
    let hash = rental
        .staff_auth
        .password_hasher()
        .hash_new_password(admitted)
        .await
        .unwrap();
    let now = Utc::now();
    let address = Email::parse("timur@example.org").unwrap().into();
    rental
        .db
        .staff
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(address, now)],
                password_hash: Some(SecretString::new(hash)),
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: rental.company,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    // Staff have `new_device_letters: true`: the very first sign-in sets the baseline device, and
    // a subsequent sign-in from an unknown device queues a security alert.
    let staff_login = json!({
        "tenant_id": rental.company,
        "identifier": "timur@example.org",
        "password": "silver compass under granite",
    });
    let staff_courier = LetterCourier::from_delivery(rental.staff_auth.letter_delivery())
        .in_time_zone("UTC")
        .unwrap();
    let (status, answer) = rental
        .post("/auth/staff/v1/auth/login", staff_login.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(staff_courier.deliver_due(&stop).await.unwrap(), 0);

    let (status, answer) = rental.post("/auth/staff/v1/auth/login", staff_login).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(staff_courier.deliver_due(&stop).await.unwrap(), 1);
    let alerts = rental.letters.of_kind(&MailKind::SECURITY_ALERT);
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].to, "timur@example.org");
}
