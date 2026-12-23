use std::process::Command;

use oxi_auth_core::ports::{NewOrganization, PlaceStore};
use pedal::database::{APP_LOGIN, STAFF_IDENTITY_LOGIN};
use sqlx::PgPool;
use uuid::Uuid;

use crate::support::{BREACH_FILE, PASSWORD, Rental, SUPERUSER};

#[tokio::test]
async fn found_leaves_no_company_on_refusal_and_never_adds_a_second_owner() {
    let (name, port, _guard) = Rental::empty_database().await;
    let db = Rental::start_application(&name).await;
    let inspect = PgPool::connect(&Rental::dsn(port, SUPERUSER, &name))
        .await
        .unwrap();
    let company = Uuid::now_v7();
    let file = std::env::temp_dir().join(format!("pedal-password-{company}"));
    let found = |id: Uuid, email: &str, owner: &str, password: &str| {
        std::fs::write(&file, password).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_pedal"))
            .arg("found")
            .env("PEDAL_DATABASE_URL", Rental::dsn(port, APP_LOGIN, &name))
            .env(
                "PEDAL_STAFF_IDENTITY_DATABASE_URL",
                Rental::dsn(port, STAFF_IDENTITY_LOGIN, &name),
            )
            .env("PEDAL_COMPANY_ID", id.to_string())
            .env("PEDAL_FIRST_OWNER_EMAIL", email)
            .env("PEDAL_FIRST_OWNER_NAME", owner)
            .env("PEDAL_FIRST_OWNER_PASSWORD_FILE", &file)
            .env("PEDAL_BREACH_FILE", BREACH_FILE)
            .output()
            .unwrap();
        std::fs::remove_file(&file).unwrap();
        output.status.success()
    };
    let counts = async || {
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM auth_rider.tenant_access),
                    (SELECT count(*) FROM auth_staff.tenant_access),
                    (SELECT count(*) FROM auth_staff.person),
                    (SELECT count(*) FROM auth_staff.role_assignment a
                     JOIN auth_staff.membership m ON m.tenant_id = a.tenant_id AND m.id = a.membership_id
                     WHERE a.tenant_id = $1 AND a.is_owner AND m.requires_second_factor)",
        )
        .bind(company)
        .fetch_one(&inspect)
        .await
        .unwrap()
    };

    let email = "owner@pedal.example";
    assert_eq!(counts().await, (0, 0, 0, 0));
    assert!(!found(company, email, "Owner", "short"));
    assert_eq!(counts().await, (0, 0, 0, 0));
    assert!(!found(company, "invalid", "Owner", PASSWORD));
    assert!(!found(company, email, " ", PASSWORD));
    assert_eq!(counts().await, (0, 0, 0, 0));

    assert!(found(company, email, "Owner", PASSWORD));
    assert!(
        db.riders
            .policy_of(company)
            .await
            .unwrap()
            .allow_self_signup
    );
    assert!(!db.staff.policy_of(company).await.unwrap().allow_self_signup);
    assert!(!found(company, email, "Owner", PASSWORD));
    assert_eq!(counts().await, (1, 1, 1, 1));
    assert!(!found(company, "other@pedal.example", "Other", PASSWORD));
    assert_eq!(counts().await, (1, 1, 1, 1));

    // A conflict while creating the owner must roll back both new organizations.
    let other = Uuid::now_v7();
    assert!(!found(other, email, "Owner", PASSWORD));
    assert_eq!(counts().await, (1, 1, 1, 1));

    // A staff organization left by an interrupted setup is not an invitation.
    db.staff
        .create_organization(
            NewOrganization {
                tenant_id: other,
                kind: "company".into(),
                name: "Existing".into(),
                allow_self_signup: false,
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    assert!(!found(other, "other@pedal.example", "Other", PASSWORD));
    assert_eq!(counts().await, (1, 2, 1, 1));
}
