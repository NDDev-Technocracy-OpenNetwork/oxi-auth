//! The queue of an organization between real connections.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxi_auth_core::{AuthError, AuthResult};
use sqlx::PgPool;
use tokio::time::sleep;
use uuid::Uuid;

use super::support::{
    Database, PROJECT_APP, READER_APP, READER_APP_IDENTITY, STAFF_APP, STAFF_APP_IDENTITY, Target,
};
use crate::{AuthDb, AuthPools};

const CONNECTIONS: usize = 20;

struct Site {
    auth: AuthDb,
    superuser: PgPool,
    database: Database,
}

impl Site {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let pools = database.separate(READER_APP, 22, READER_APP_IDENTITY, 4);
        let auth = AuthDb::connect(target.schema, target.rule, pools, target.catalog).await;
        Self {
            superuser: database.superuser().await,
            auth: auth.unwrap(),
            database,
        }
    }

    async fn change(&self, organization: Uuid) -> AuthResult<Duration> {
        let started = Instant::now();
        let mut tx = self.auth.tenant_write(organization).await?;
        tx.change_rights().await?;
        tx.commit().await?;
        Ok(started.elapsed())
    }

    async fn rely(&self, organization: Uuid) -> AuthResult<Duration> {
        let started = Instant::now();
        let mut tx = self.auth.tenant_write(organization).await?;
        tx.rely_on_rights().await?;
        tx.commit().await?;
        Ok(started.elapsed())
    }
}

const SOON: Duration = Duration::from_millis(1_900);
const LIMIT: Duration = Duration::from_millis(1_900);
const MAX_WAIT: Duration = Duration::from_secs(10);

fn soon(entered: AuthResult<Duration>, what: &str) {
    let waited = entered.expect(what);
    assert!(waited < SOON, "{what}: {waited:?}");
}

fn busy(entered: AuthResult<Duration>, what: &str) {
    assert!(
        matches!(entered, Err(AuthError::Busy)),
        "{what}: {entered:?}"
    );
}

#[tokio::test]
async fn a_change_is_alone_and_those_who_rely_are_together() {
    let site = Site::start().await;
    let (own, other) = (Uuid::now_v7(), Uuid::now_v7());

    let mut holder = site.auth.tenant_write(own).await.unwrap();
    holder.rely_on_rights().await.unwrap();
    soon(site.rely(own).await, "two rely at once");
    soon(site.change(other).await, "another organization is free");
    let started = Instant::now();
    busy(site.change(own).await, "a change waits for whoever relies");
    let waited = started.elapsed();
    assert!(waited > LIMIT && waited < MAX_WAIT, "{waited:?}");
    holder.commit().await.unwrap();

    let mut holder = site.auth.tenant_write(own).await.unwrap();
    holder.change_rights().await.unwrap();
    let (rely, change) = tokio::join!(site.rely(own), site.change(own));
    busy(rely, "nobody relies during a change");
    busy(change, "changes go one by one");
    holder.rollback().await.unwrap();
    soon(
        site.change(own).await,
        "the end of the transaction frees the queue",
    );
}

#[tokio::test]
async fn the_name_of_a_queue_is_the_same_for_every_release() {
    let site = Site::start().await;
    let own = Uuid::now_v7();
    let mut neighbour = site.superuser.begin().await.unwrap();
    let name = format!("oxi-auth.organization.auth_reader.{own}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(name)
        .execute(&mut *neighbour)
        .await
        .unwrap();
    busy(
        site.rely(own).await,
        "a neighbouring release changes the rights",
    );

    // The other kind of people has queues of its own.
    let staff = Target::staff();
    site.database.migrate(&staff).await;
    let pools = site.database.separate(STAFF_APP, 1, STAFF_APP_IDENTITY, 1);
    let staff = AuthDb::connect(staff.schema, staff.rule, pools, staff.catalog)
        .await
        .unwrap();
    let mut tx = staff.tenant_write(own).await.unwrap();
    tx.change_rights().await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_change_does_not_starve_behind_twenty_connections() {
    let site = Site::start().await;
    let own = Uuid::now_v7();
    let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
    let stream = async {
        let one = || async {
            while !stop.load(Ordering::Relaxed) {
                let mut tx = site.auth.tenant_write(own).await.unwrap();
                tx.rely_on_rights().await.unwrap();
                sleep(Duration::from_millis(20)).await;
                tx.commit().await.unwrap();
                done.fetch_add(1, Ordering::Relaxed);
            }
        };
        let mut workers = Vec::new();
        for _ in 0..CONNECTIONS {
            workers.push(one());
        }
        futures(workers).await;
    };
    let changes = async {
        // Opening twenty connections takes a while on a busy machine.
        while done.load(Ordering::Relaxed) < CONNECTIONS * 2 {
            sleep(Duration::from_millis(10)).await;
        }
        let before = done.load(Ordering::Relaxed);
        let mut waited = Vec::new();
        for _ in 0..10 {
            waited.push(site.change(own).await);
            sleep(Duration::from_millis(30)).await;
        }
        stop.store(true, Ordering::Relaxed);
        (waited, done.load(Ordering::Relaxed) - before)
    };
    let ((), (waited, meanwhile)) = tokio::join!(stream, changes);
    for one in waited {
        soon(one, "a change under a stream");
    }
    assert!(
        meanwhile > CONNECTIONS,
        "the stream itself stood: {meanwhile}"
    );
}

/// Runs all of them at once on the thread of the test.
async fn futures<F: Future<Output = ()>>(all: Vec<F>) {
    let mut all: Vec<_> = all.into_iter().map(|one| Some(Box::pin(one))).collect();
    std::future::poll_fn(|cx| {
        for slot in &mut all {
            if slot
                .as_mut()
                .is_some_and(|one| one.as_mut().poll(cx).is_ready())
            {
                *slot = None;
            }
        }
        if all.iter().all(Option::is_none) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

#[tokio::test]
async fn several_organizations_are_entered_in_one_order() {
    let site = Site::start().await;
    let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let block = |first: Uuid, second: Uuid| {
        let auth = &site.auth;
        async move {
            let mut tx = auth.identity_write().await?;
            tx.change_rights_of(&BTreeSet::from([first, second]))
                .await?;
            sleep(Duration::from_millis(5)).await;
            tx.commit().await
        }
    };
    for _ in 0..20 {
        let (one, two) = tokio::join!(block(a, b), block(b, a));
        one.unwrap();
        two.unwrap();
    }

    // The lower number first: whoever waits for it does not hold the higher one yet.
    let mut holder = site.auth.tenant_write(a).await.unwrap();
    holder.change_rights().await.unwrap();
    let blocked = async {
        let mut tx = site.auth.identity_write().await.unwrap();
        tx.change_rights_of(&BTreeSet::from([b, a])).await
    };
    let meanwhile = async {
        sleep(Duration::from_millis(300)).await;
        let higher = site.change(b).await;
        holder.commit().await.unwrap();
        higher
    };
    let (blocked, higher) = tokio::join!(blocked, meanwhile);
    soon(higher, "the higher number is still free");
    blocked.unwrap();
    let mut tx = site.auth.identity_write().await.unwrap();
    tx.change_rights_of(&BTreeSet::new()).await.unwrap();
}

#[tokio::test]
async fn two_who_rely_and_then_change_get_an_answer() {
    let site = Site::start().await;
    let own = Uuid::now_v7();
    let mut one = site.auth.tenant_write(own).await.unwrap();
    let mut two = site.auth.tenant_write(own).await.unwrap();
    one.rely_on_rights().await.unwrap();
    two.rely_on_rights().await.unwrap();
    let started = Instant::now();
    let first = async {
        let entered = one.change_rights().await;
        one.rollback().await.unwrap();
        entered
    };
    let second = async {
        let entered = two.change_rights().await;
        two.rollback().await.unwrap();
        entered
    };
    let (first, second) = tokio::join!(first, second);
    let refused = [&first, &second]
        .into_iter()
        .filter(|entered| matches!(entered, Err(AuthError::Busy)))
        .count();
    assert!(refused >= 1, "{first:?} {second:?}");
    assert!(started.elapsed() < MAX_WAIT);
}

#[tokio::test]
async fn inside_a_project_the_queue_is_left_with_the_transaction_of_the_project() {
    let site = Site::start().await;
    let own = Uuid::now_v7();
    let pool = site.database.pool(PROJECT_APP, 1).await;
    let target = Target::reader();
    let shared = AuthPools::shared_login(&pool.connect_options(), 1);
    let auth = AuthDb::connect(target.schema, target.rule, shared, target.catalog)
        .await
        .unwrap();

    let mut project = pool.begin().await.unwrap();
    let refused = auth
        .in_tenant(&mut project, own, async |tx| {
            tx.change_rights().await?;
            Err::<(), _>(AuthError::LastOwnerGuard)
        })
        .await;
    assert!(matches!(refused, Err(AuthError::LastOwnerGuard)));
    soon(site.change(own).await, "a refused call leaves the queue");

    auth.in_tenant(&mut project, own, async |tx| tx.change_rights().await)
        .await
        .unwrap();
    busy(site.rely(own).await, "the project has not finished yet");
    project.commit().await.unwrap();
    soon(site.change(own).await, "the project has finished");
}
