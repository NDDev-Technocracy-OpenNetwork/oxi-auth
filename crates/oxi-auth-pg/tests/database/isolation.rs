//! Rows of one organization stay invisible to another, on one and the same connection.

use std::sync::atomic::Ordering;
use std::time::Duration;

use oxi_auth_core::ports::PlaceStore;
use uuid::Uuid;

use super::support::{
    Database, READER_APP, READER_APP_IDENTITY, Target, code, run, tenant, through_proxy,
};
use crate::db::{AuthTx, Tenant};
use crate::{AuthDb, AuthPools, PgAuthStore};

/// Store whose tenant mode has a single connection.
async fn single_connection(database: &Database, target: &Target) -> PgAuthStore {
    AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        database.separate(READER_APP, 1, READER_APP_IDENTITY, 1),
        target.catalog.clone(),
    )
    .await
    .map(PgAuthStore::new)
    .unwrap()
}

/// Backend process and number of visible places of `tenant_id`.
async fn look(tx: &mut AuthTx<'_, Tenant>, tenant_id: Uuid) -> (i32, i64) {
    sqlx::query_as("SELECT pg_backend_pid(), (SELECT count(*) FROM place WHERE tenant_id = $1)")
        .bind(tenant_id)
        .fetch_one(tx.conn())
        .await
        .unwrap()
}

#[tokio::test]
async fn one_connection_never_carries_an_organization_over() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = single_connection(&database, &target).await;
    let (a, b) = (tenant(&store).await, tenant(&store).await);

    let mut tx = store.db().tenant_read(a).await.unwrap();
    let (backend, seen) = look(&mut tx, a).await;
    assert_eq!(seen, 1);
    tx.commit().await.unwrap();

    // Another organization on the same connection: nothing to read, change, or plant.
    let mut tx = store.db().tenant_write(b).await.unwrap();
    assert_eq!(look(&mut tx, a).await, (backend, 0));
    let changed = sqlx::query("UPDATE place SET name = 'taken' WHERE id = $1")
        .bind(a)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 0);
    let planted = sqlx::query(
        "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name)
         VALUES ($1, $2, $2, ARRAY[$2], 'branch', 'planted')",
    )
    .bind(Uuid::now_v7())
    .bind(a)
    .execute(tx.conn())
    .await;
    assert_eq!(code(planted), "42501");
    drop(tx);

    // A write in a read-only transaction is refused by the database, not only by the types.
    let mut tx = store.db().tenant_read(a).await.unwrap();
    let write = sqlx::query("UPDATE place SET name = 'changed' WHERE id = $1 RETURNING id")
        .bind(a)
        .fetch_optional(tx.conn())
        .await;
    assert_eq!(code(write), "25006");
    tx.rollback().await.unwrap();

    // Dropped without a commit, then used by another organization.
    let mut tx = store.db().tenant_write(a).await.unwrap();
    sqlx::query("UPDATE place SET name = 'dropped'")
        .execute(tx.conn())
        .await
        .unwrap();
    drop(tx);
    let mut tx = store.db().tenant_read(b).await.unwrap();
    assert_eq!(look(&mut tx, a).await, (backend, 0));
    tx.commit().await.unwrap();
    let places = store.places_of(a).await.unwrap();
    assert_eq!(
        places[0].name, "Organization",
        "a dropped transaction was kept"
    );

    assert!(store.db().tenant_read(Uuid::nil()).await.is_err());
}

#[tokio::test]
async fn slow_query_is_stopped_by_the_server() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let id = tenant(&store).await;
    let db = store
        .db()
        .clone()
        .with_statement_timeout(Duration::from_millis(100));
    let mut tx = db.tenant_read(id).await.unwrap();
    let slow = sqlx::query("SELECT pg_sleep(30)").execute(tx.conn()).await;
    assert_eq!(code(slow), "57014");
}

#[tokio::test]
async fn one_check_takes_four_round_trips() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let (pool, trips) = through_proxy(database.options(READER_APP)).await;
    let store = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::separate(
            &pool.connect_options(),
            1,
            &database.options(READER_APP_IDENTITY),
            1,
        ),
        target.catalog.clone(),
    )
    .await
    .map(PgAuthStore::new)
    .unwrap();
    let id = tenant(&store).await;
    // The first call also prepares the statements.
    store.places_of(id).await.unwrap();

    // The pool itself checks every connection it gets back.
    let pool = store.db().pools.tenant();
    let before = trips.load(Ordering::SeqCst);
    for _ in 0..10 {
        drop(pool.acquire().await.unwrap());
    }
    let by_pool = trips.load(Ordering::SeqCst) - before;

    let before = trips.load(Ordering::SeqCst);
    for _ in 0..10 {
        store.places_of(id).await.unwrap();
    }
    let taken = trips.load(Ordering::SeqCst) - before;
    assert_eq!(taken - by_pool, 40, "10 checks: BEGIN, mode, query, COMMIT");
}

#[tokio::test]
async fn commits_reach_the_disk_whatever_the_project_has_set() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;
    for (set, expected) in [
        ("off", "on"),
        ("on", "on"),
        ("remote_apply", "remote_apply"),
    ] {
        run(
            &superuser,
            format!(
                "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET synchronous_commit = {set}',
                 current_database()); END $$"
            ),
        )
        .await;
        let store = database.connect(&target).await.unwrap();
        let mut tx = store.db().identity_write().await.unwrap();
        let used: String = sqlx::query_scalar("SELECT current_setting('synchronous_commit')")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(used, expected, "{set}");
    }
}

/// A project may have made every transaction of its database stricter.
#[tokio::test]
async fn own_transactions_do_not_take_their_level_from_the_database() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&superuser)
        .await
        .unwrap();
    let stricter = "SET default_transaction_isolation = 'serializable'";
    run(&superuser, format!("ALTER DATABASE {name} {stricter}")).await;

    let store = database.connect(&target).await.unwrap();
    let (db, id) = (store.db(), Uuid::now_v7());
    let level = "SELECT current_setting('transaction_isolation')";
    let mut levels: Vec<String> = Vec::new();
    for tx in [db.tenant_read(id).await, db.tenant_write(id).await] {
        let mut tx = tx.unwrap();
        levels.push(
            sqlx::query_scalar(level)
                .fetch_one(tx.conn())
                .await
                .unwrap(),
        );
    }
    for tx in [db.identity_read().await, db.identity_write().await] {
        let mut tx = tx.unwrap();
        levels.push(
            sqlx::query_scalar(level)
                .fetch_one(tx.conn())
                .await
                .unwrap(),
        );
    }
    assert_eq!(levels, ["read committed"; 4]);
}
