//! The connection breaks at every point of a merge and of its undo: everything is written or
//! nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use oxi_auth_core::ports::{MergeStore, PeopleStore};
use sqlx::postgres::PgConnectOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::site::{Site, agreement, allowed};
use crate::database_tests::support::{READER_APP, READER_APP_IDENTITY};
use crate::store::{merge, separate};
use crate::{AuthDb, AuthPools};

/// A way to the server that goes through this process. Once the client has spoken `left` times more, the
/// connection is dropped before the words get to the server.
async fn breaking(options: PgConnectOptions, left: Arc<AtomicUsize>) -> PgConnectOptions {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = (options.get_host().to_owned(), options.get_port());
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let mut server = TcpStream::connect(server.clone()).await.unwrap();
            let left = Arc::clone(&left);
            tokio::spawn(async move {
                let (mut from_client, mut from_server) = ([0; 65_536], [0; 65_536]);
                let mut server_spoke = true;
                loop {
                    tokio::select! {
                        Ok(n @ 1..) = client.read(&mut from_client) => {
                            if server_spoke {
                                let enough = left.try_update(
                                    Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1),
                                );
                                if enough.is_err() {
                                    break;
                                }
                            }
                            server_spoke = false;
                            server.write_all(&from_client[..n]).await.unwrap();
                        }
                        Ok(n @ 1..) = server.read(&mut from_server) => {
                            server_spoke = true;
                            if client.write_all(&from_server[..n]).await.is_err() {
                                break;
                            }
                        }
                        else => break,
                    }
                }
            });
        }
    });
    options.port(port)
}

/// A site where a merge and its undo write to every table they can.
async fn full(site: &Site) -> [Uuid; 2] {
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let there = site.ordinary(site.organizations[1]);
    let mut tx = site.store.db().identity_write().await.unwrap();
    let moved = crate::store::add_member(&mut tx, gone.person_id, there, Utc::now()).await;
    let moved = tx.finish(moved).await.unwrap();
    let [here, there] = site.organizations;
    site.run(format!(
        "INSERT INTO role (id, tenant_id, name, permissions)
         VALUES ('{role}', '{here}', 'Viewer', '{{cases.view}}');
         INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
         VALUES (uuidv7(), '{here}', '{gone}', '{role}', '{here}');
         INSERT INTO personal_permission
             (id, tenant_id, membership_id, permission, effect, place_id)
         VALUES (uuidv7(), '{here}', '{gone}', 'money.pay', 'deny', '{here}');
         INSERT INTO session
             (id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
              person_epoch, membership_epoch, methods, authenticated_at, confirmed_at,
              refresh_salt, rotated_at, created_at, last_seen_at, idle_expires_at, expires_at)
         VALUES (uuidv7(), '{there}', '{there}', '{moved}', '{person}', 'https://a.example',
                 'browser', 'web', 1, 1, '{{pwd}}', now(), now(), decode(repeat('01', 32), 'hex'),
                 now(), now(), now(), now() + '1 day', now() + '1 day');
         INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject)
         VALUES (uuidv7(), '{person}', 'google', 'issuer', 'gone');
         INSERT INTO one_time_codes (id_hash, tenant_id, person_id, channel, purpose, target_hash,
                                     code_hash, attempts_left, expires_at)
         VALUES ('code', '{here}', '{person}', 'email', 'sign_in', 't', 'h', 3, now() + '1 day');",
        role = Uuid::now_v7(),
        gone = gone.membership_id,
        moved = moved.membership_id,
        person = moved.person_id,
    ))
    .await;
    [kept.person_id, gone.person_id]
}

#[tokio::test]
async fn a_broken_connection_leaves_everything_or_nothing() {
    let site = Site::start().await;
    let [kept, gone] = full(&site).await;
    let left = Arc::new(AtomicUsize::new(usize::MAX));
    let identity = breaking(
        site.database.options(READER_APP_IDENTITY),
        Arc::clone(&left),
    )
    .await;
    let auth = AuthDb::connect(
        site.target.schema.clone(),
        site.target.rule.clone(),
        AuthPools::separate(&site.database.options(READER_APP), 1, &identity, 1),
        Arc::clone(&site.target.catalog),
    )
    .await
    .unwrap();
    let by = site.administrator();
    let before = site.everything().await;
    let shown = site.plan(kept, gone).await.unwrap();
    let agreed = agreement(shown.draft().fingerprint());

    let mut points = 0;
    let merged = loop {
        left.store(points, Ordering::SeqCst);
        let done = async {
            let mut tx = auth.identity_write().await?;
            let merged = merge(&mut tx, &site.order(kept, gone), &agreed, allowed()).await;
            tx.finish(merged).await
        };
        match done.await {
            Ok(merged) => break merged,
            Err(_) => assert_eq!(site.everything().await, before, "broken at {points}"),
        }
        points += 1;
        assert!(points < 200);
    };
    assert!(points > 20, "a merge of {points} steps proves little");
    let after = site.everything().await;
    assert_ne!(after, before);

    let id = merged.record.id;
    left.store(usize::MAX, Ordering::SeqCst);
    let shown = site.store.plan_separation(id, by.clone()).await.unwrap();
    let mut points = 0;
    loop {
        left.store(points, Ordering::SeqCst);
        let done = async {
            let mut tx = auth.identity_write().await?;
            let separated = separate(&mut tx, id, &by, shown.fingerprint()).await;
            tx.finish(separated).await
        };
        match done.await {
            Ok(_) => break,
            Err(_) => assert_eq!(site.everything().await, after, "broken at {points}"),
        }
        points += 1;
        assert!(points < 200);
    }
    assert!(points > 20, "an undo of {points} steps proves little");
    // Nobody is left out: both people work again.
    for person in [kept, gone] {
        let person = site.store.find_person(person).await.unwrap().unwrap();
        assert_eq!(person.merged_into, None);
    }
}
