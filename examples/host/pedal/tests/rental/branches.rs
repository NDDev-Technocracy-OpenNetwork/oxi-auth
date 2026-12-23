use oxi_auth_core::ports::PlaceStore;
use pedal::branches::open_branch;

use crate::support::Rental;

#[tokio::test]
async fn a_branch_is_a_place_of_the_staff() {
    let rental = Rental::open().await;
    let branch = open_branch(&rental.db, rental.company, "Riverside")
        .await
        .unwrap();
    let places = rental.db.staff.places_of(rental.company).await.unwrap();
    let names: Vec<_> = places
        .iter()
        .map(|place| (place.row.path.place(), place.name.as_str()))
        .collect();
    assert_eq!(names, [(rental.company, "Pedal"), (branch, "Riverside")]);
    assert_eq!(rental.count("branch").await, 1);
}
