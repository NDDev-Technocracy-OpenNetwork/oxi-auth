//! Organizations and the places inside them.

use oxi_auth_core::AuthError;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::{ByServer, PlaceSpec, PlaceStore};
use oxi_auth_core::rights::{PlaceStatus, PlaceTree};
use uuid::Uuid;

use crate::support::TestEnv;

fn spec(id: Uuid, parent_id: Uuid) -> PlaceSpec {
    PlaceSpec {
        id,
        parent_id,
        kind: "branch".to_owned(),
        name: "A branch".to_owned(),
    }
}

#[tokio::test]
async fn description_of_places_can_be_repeated_and_moves_whole_branches() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let root = env.tenant("acme").await;
    let [north, south, hall, desk] = std::array::from_fn(|_| Uuid::now_v7());
    let places = vec![
        spec(north, root),
        spec(south, root),
        spec(hall, north),
        spec(desk, hall),
    ];
    let paths = async || {
        let stored = env.pg.places_of(root).await.unwrap();
        let rows = stored
            .into_iter()
            .map(|place| place.row)
            .collect::<Vec<_>>();
        PlaceTree::new(rows.clone()).expect("the tree is whole");
        rows
    };
    env.pg
        .put_places(ByServer, root, places.clone(), now)
        .await
        .unwrap();
    let first = paths().await;
    env.pg
        .put_places(ByServer, root, places, now)
        .await
        .unwrap();
    assert_eq!(paths().await, first);

    env.pg
        .put_places(ByServer, root, vec![spec(hall, south)], now)
        .await
        .unwrap();
    let moved = paths().await;
    let path_of_desk = moved.iter().find(|row| row.path.place() == desk).unwrap();
    assert_eq!(path_of_desk.path.ids(), [root, south, hall, desk]);

    let version = env.pg.policy_of(root).await.unwrap().version;
    env.pg
        .suspend_place(ByServer, root, south, now)
        .await
        .unwrap();
    let rows = paths().await;
    let row = rows.iter().find(|row| row.path.place() == south).unwrap();
    assert_eq!(row.status, PlaceStatus::Suspended);
    assert_eq!(env.pg.policy_of(root).await.unwrap().version, version + 1);
}

#[tokio::test]
async fn impossible_places_are_refused_and_nothing_stays() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let (root, other) = (env.tenant("a").await, env.tenant("b").await);
    let branch = env.place(root, root, "branch").await;
    let point = env.place(root, branch, "point").await;
    let foreign = env.place(other, other, "branch").await;
    let before = env.pg.places_of(root).await.unwrap();

    let circle = env
        .pg
        .put_places(ByServer, root, vec![spec(branch, point)], now)
        .await;
    assert!(
        matches!(circle, Err(AuthError::InvalidConfig(_))),
        "{circle:?}"
    );
    for (what, places) in [
        (
            "a parent of another organization",
            vec![spec(Uuid::now_v7(), foreign)],
        ),
        (
            "the second one has no parent",
            vec![
                spec(Uuid::now_v7(), root),
                spec(Uuid::now_v7(), Uuid::now_v7()),
            ],
        ),
    ] {
        let result = env.pg.put_places(ByServer, root, places, now).await;
        assert!(
            matches!(result, Err(AuthError::NotFound(_))),
            "{what}: {result:?}"
        );
    }
    // The row rule of the database refuses this one, whatever the code does.
    let taken = env
        .pg
        .put_places(ByServer, root, vec![spec(foreign, root)], now)
        .await;
    assert!(
        matches!(taken, Err(AuthError::TenantIsolationViolation)),
        "{taken:?}"
    );
    let mut deep = Vec::new();
    let mut parent = root;
    for _ in 0..32 {
        let id = Uuid::now_v7();
        deep.push(spec(id, parent));
        parent = id;
    }
    let too_deep = env.pg.put_places(ByServer, root, deep.clone(), now).await;
    assert!(
        matches!(too_deep, Err(AuthError::InvalidConfig(_))),
        "{too_deep:?}"
    );
    assert_eq!(env.pg.places_of(root).await.unwrap(), before);

    deep.pop();
    env.pg.put_places(ByServer, root, deep, now).await.unwrap();
}

#[tokio::test]
async fn a_place_moves_with_everything_below_it() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let (root, other) = (env.tenant("a").await, env.tenant("b").await);
    let north = env.place(root, root, "north").await;
    let south = env.place(root, root, "south").await;
    let hall = env.place(root, north, "hall").await;
    let desk = env.place(root, hall, "desk").await;
    let foreign = env.place(other, other, "branch").await;
    let version = env.pg.policy_of(root).await.unwrap().version;

    env.pg
        .suspend_place(ByServer, root, hall, now)
        .await
        .unwrap();
    env.pg
        .move_place(ByServer, root, hall, south, now)
        .await
        .unwrap();
    let stored = env.pg.places_of(root).await.unwrap();
    let find = |id| {
        stored
            .iter()
            .find(|place| place.row.path.place() == id)
            .unwrap()
    };
    assert_eq!(find(desk).row.path.ids(), [root, south, hall, desk]);
    assert_eq!(
        find(hall).row.status,
        PlaceStatus::Suspended,
        "only the place changes"
    );
    assert!(find(hall).name.starts_with("hall "));
    assert_eq!(env.pg.policy_of(root).await.unwrap().version, version + 2);

    for (place, under) in [(hall, desk), (hall, hall), (root, south)] {
        let moved = env.pg.move_place(ByServer, root, place, under, now).await;
        assert!(
            matches!(moved, Err(AuthError::InvalidConfig(_))),
            "{moved:?}"
        );
    }
    let unknown = Uuid::now_v7();
    for (place, under) in [
        (foreign, root),
        (hall, foreign),
        (unknown, root),
        (hall, unknown),
    ] {
        let moved = env.pg.move_place(ByServer, root, place, under, now).await;
        assert!(matches!(moved, Err(AuthError::NotFound(_))), "{moved:?}");
    }
    assert_eq!(env.pg.places_of(root).await.unwrap(), stored);
}
