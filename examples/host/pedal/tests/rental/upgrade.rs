use oxi_auth_core::ports::PlaceStore;
use pedal::branches::open_branch;

use crate::support::Rental;

/// The same release starts again and changes nothing.
#[tokio::test]
async fn a_restart_keeps_everything() {
    let rental = Rental::open().await;
    open_branch(&rental.db, rental.company, "Riverside")
        .await
        .unwrap();
    let db = Rental::start_application(&rental.name).await;
    assert_eq!(db.staff.places_of(rental.company).await.unwrap().len(), 2);
}

/// A newer release has already migrated the database and was then rolled back. This release
/// migrates and starts all the same.
#[tokio::test]
async fn the_previous_release_starts_after_a_rollback() {
    let rental = Rental::open().await;
    for journal in [
        "auth_rider._oxi_auth_migrations",
        "auth_staff._oxi_auth_migrations",
        "public._sqlx_migrations",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {journal} (version, description, success, checksum, execution_time)
             VALUES (20990101000000, 'of a newer release', true, '', 0)"
        )))
        .execute(&rental.superuser)
        .await
        .unwrap();
    }
    let db = Rental::start_application(&rental.name).await;
    assert!(db.staff.organization_exists(rental.company).await.unwrap());
}
