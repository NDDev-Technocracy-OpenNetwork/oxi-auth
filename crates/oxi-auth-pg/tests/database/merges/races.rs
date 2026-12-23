//! Two connections about one person. The first one stops before it commits, the second one has to
//! wait for it, and then it sees what the first one did.

use std::time::{Duration, Instant};

use chrono::Utc;
use oxi_auth_core::merge::{MergeError, RefusalCause};
use oxi_auth_core::people::PersonNow;
use oxi_auth_core::ports::{MembershipStore, MergeStore, PeopleStore};
use oxi_auth_core::rights::PersonStatus;
use oxi_auth_core::{AuthError, AuthResult};
use tokio::time::sleep;
use uuid::Uuid;

use super::site::{Site, agreement, allowed};
use crate::database_tests::support::PROJECT_APP;
use crate::store::merges::plan_merge;
use crate::store::{add_member, block_person, hold_person_here, merge, separate};

/// Long enough for the second connection to come to the lock.
const HOLD: Duration = Duration::from_millis(300);

fn why<T: std::fmt::Debug>(result: AuthResult<T>) -> MergeError {
    match result {
        Err(AuthError::NotMerged(error)) => *error,
        other => panic!("not refused: {other:?}"),
    }
}

async fn status(site: &Site, person: Uuid) -> PersonStatus {
    site.store
        .find_person(person)
        .await
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test]
async fn a_block_that_was_faster_is_seen_by_the_merge() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    let shown = site.plan(kept, gone).await.unwrap();
    for blocked in [kept, gone] {
        let mut first = site.store.db().identity_write().await.unwrap();
        block_person(&mut first, blocked, Utc::now()).await.unwrap();
        let (merged, ()) = tokio::join!(
            site.store.merge(
                site.order(kept, gone),
                agreement(shown.draft().fingerprint()),
                allowed()
            ),
            async {
                sleep(HOLD).await;
                first.commit().await.unwrap();
            }
        );
        // The plan that was shown knew nothing about the block.
        assert_eq!(why(merged), MergeError::Outdated);
        site.store
            .unblock_person(blocked, Utc::now())
            .await
            .unwrap();
    }
    site.store.block_person(gone, Utc::now()).await.unwrap();
    site.merge(kept, gone).await.unwrap();
    assert_eq!(status(&site, kept).await, PersonStatus::Blocked);
    assert_eq!(status(&site, gone).await, PersonStatus::Merged);
}

#[tokio::test]
async fn a_block_that_was_slower_finds_the_joined_person() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    let shown = site.plan(kept, gone).await.unwrap();
    let mut first = site.store.db().identity_write().await.unwrap();
    let order = site.order(kept, gone);
    merge(
        &mut first,
        &order,
        &agreement(shown.draft().fingerprint()),
        allowed(),
    )
    .await
    .unwrap();
    let now = Utc::now();
    let (of_kept, of_gone, ()) = tokio::join!(
        site.store.block_person(kept, now),
        async {
            // The pool has two connections, one of them is the first.
            sleep(2 * HOLD).await;
            site.store.block_person(gone, now).await
        },
        async {
            sleep(HOLD).await;
            first.commit().await.unwrap();
        }
    );
    of_kept.unwrap();
    // Whoever blocks by the old number learns that it is closed and has to look again.
    assert!(matches!(of_gone, Err(AuthError::NotFound(_))));
    assert_eq!(status(&site, kept).await, PersonStatus::Blocked);
    assert_eq!(status(&site, gone).await, PersonStatus::Merged);
}

/// The queue of the new organization is not among those the merge holds, so it starts over.
#[tokio::test]
async fn an_organization_that_let_the_person_in_meanwhile_is_not_forgotten() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    let mut first = site.store.db().identity_write().await.unwrap();
    let there = site.ordinary(site.organizations[1]);
    let joined = add_member(&mut first, gone, there, Utc::now())
        .await
        .unwrap();
    // The plan as it will be: only this transaction sees the new membership.
    let order = site.order(kept, gone);
    let shown = plan_merge(&mut first, &order, None).await.unwrap();
    let (merged, ()) = tokio::join!(
        site.store
            .merge(order.clone(), agreement(shown.fingerprint()), allowed()),
        async {
            sleep(HOLD).await;
            first.commit().await.unwrap();
        }
    );
    merged.unwrap();
    let moved = site.store.memberships_of(kept).await.unwrap();
    assert!(
        moved
            .iter()
            .any(|membership| membership.membership_id == joined.membership_id)
    );
    assert_eq!(site.store.memberships_of(gone).await.unwrap().len(), 1);

    // The other way round: nobody lets in a record that has just been joined.
    let late = site.person("late").await.person_id;
    let shown = site.plan(kept, late).await.unwrap();
    let mut first = site.store.db().identity_write().await.unwrap();
    let agreed = agreement(shown.draft().fingerprint());
    merge(&mut first, &site.order(kept, late), &agreed, allowed())
        .await
        .unwrap();
    let there = site.ordinary(site.organizations[1]);
    let (joined, ()) = tokio::join!(site.store.add_member(late, there, Utc::now()), async {
        sleep(HOLD).await;
        first.commit().await.unwrap();
    });
    assert!(matches!(joined, Err(AuthError::NotFound(_))), "{joined:?}");
}

/// Whoever changes rights in any organization of the two waits for the merge, also in the one that
/// let the person in while the merge was waiting.
#[tokio::test]
async fn the_queue_of_every_organization_is_held() {
    let site = Site::start().await;
    let held = async || {
        let queues: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
             WHERE l.locktype = 'advisory' AND l.granted AND l.mode = 'ExclusiveLock'
               AND d.datname = current_database()",
        )
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        queues
    };
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let order = site.order(kept.person_id, gone.person_id);
    let shown = site.plan(order.kept, order.gone).await.unwrap();
    let agreed = agreement(shown.draft().fingerprint());
    let mut tx = site.store.db().identity_write().await.unwrap();
    merge(&mut tx, &order, &agreed, allowed()).await.unwrap();
    assert_eq!(held().await, 1);
    tx.rollback().await.unwrap();
    assert_eq!(held().await, 0);

    let mut first = site.store.db().identity_write().await.unwrap();
    let there = site.ordinary(site.organizations[1]);
    add_member(&mut first, order.gone, there, Utc::now())
        .await
        .unwrap();
    let shown = plan_merge(&mut first, &order, None).await.unwrap();
    let agreed = agreement(shown.fingerprint());
    let mut second = site.store.db().identity_write().await.unwrap();
    let (merged, ()) = tokio::join!(merge(&mut second, &order, &agreed, allowed()), async {
        sleep(HOLD).await;
        first.commit().await.unwrap();
    });
    merged.unwrap();
    assert_eq!(held().await, 2);
    second.commit().await.unwrap();
}

/// Both ways round and into two different people: exactly one of two merges succeeds, and neither
/// waits for ever.
#[tokio::test]
async fn of_two_merges_of_one_person_one_succeeds() {
    let site = Site::start().await;
    for round in 0..6 {
        let name = |who: &str| format!("{who}{round}");
        let a = site.person(&name("a")).await.person_id;
        let b = site.person(&name("b")).await.person_id;
        let c = site.person(&name("c")).await.person_id;
        let second = if round % 2 == 0 { (b, a) } else { (c, b) };
        let plans = (
            site.plan(a, b).await.unwrap(),
            site.plan(second.0, second.1).await.unwrap(),
        );
        let (one, other) = tokio::join!(
            site.store.merge(
                site.order(a, b),
                agreement(plans.0.draft().fingerprint()),
                allowed()
            ),
            site.store.merge(
                site.order(second.0, second.1),
                agreement(plans.1.draft().fingerprint()),
                allowed()
            ),
        );
        let refused = match (one, other) {
            (Ok(_), refused) | (refused, Ok(_)) => why(refused),
            both => panic!("{both:?}"),
        };
        let MergeError::Refused(refusal) = refused else {
            panic!("{refused:?}");
        };
        // The joined record is nowhere a member any more, so an administrator hears first that they
        // do not manage it.
        assert!(
            matches!(
                refusal.for_journal(),
                RefusalCause::OutsideAdministration { .. } | RefusalCause::RecordClosed { .. }
            ),
            "{refusal:?}"
        );
    }
}

/// A block looks the same as the one the merge has put there. It was set again, so the undo does
/// not lift it.
#[tokio::test]
async fn a_block_repeated_during_the_undo_stays_on_both() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    site.store.block_person(gone, Utc::now()).await.unwrap();
    let merged = site.merge(kept, gone).await.unwrap().record.id;
    let by = site.administrator();
    let shown = site.store.plan_separation(merged, by.clone());
    let shown = shown.await.unwrap();

    let mut first = site.store.db().identity_write().await.unwrap();
    block_person(&mut first, kept, Utc::now()).await.unwrap();
    let (separated, ()) = tokio::join!(
        site.store
            .separate(merged, by.clone(), shown.fingerprint().clone()),
        async {
            sleep(HOLD).await;
            first.commit().await.unwrap();
        }
    );
    assert_eq!(why(separated), MergeError::Outdated);
    let shown = site.store.plan_separation(merged, by.clone());
    let shown = shown.await.unwrap();
    let separated = site.store.separate(merged, by, shown.fingerprint().clone());
    separated.await.unwrap();
    for person in [kept, gone] {
        assert_eq!(status(&site, person).await, PersonStatus::Blocked);
    }
}

#[tokio::test]
async fn a_merge_is_undone_once() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let merged = site.merge(kept.person_id, gone.person_id).await.unwrap();
    let (id, by) = (merged.record.id, site.administrator());
    let shown = site.store.plan_separation(id, by.clone()).await.unwrap();
    let mut first = site.store.db().identity_write().await.unwrap();
    separate(&mut first, id, &by, shown.fingerprint())
        .await
        .unwrap();
    let (again, ()) = tokio::join!(
        site.store
            .separate(id, by.clone(), shown.fingerprint().clone()),
        async {
            sleep(HOLD).await;
            first.commit().await.unwrap();
        }
    );
    let MergeError::Refused(refusal) = why(again) else {
        panic!("not refused");
    };
    assert_eq!(*refusal.for_journal(), RefusalCause::AlreadyUndone);
}

/// Under a stricter level the project would not see an organization that let the person in while it
/// waited, so it is told at once.
#[tokio::test]
async fn a_stricter_transaction_of_the_project_is_refused() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    let shown = site.plan(kept, gone).await.unwrap();
    let agreed = agreement(shown.draft().fingerprint());
    let pool = site
        .database
        .pool(crate::database_tests::support::PROJECT_APP, 1)
        .await;
    let store = site.database.connect_shared(&site.target, &pool).await;
    for (begin, allowed_here) in [
        ("BEGIN ISOLATION LEVEL REPEATABLE READ", false),
        ("BEGIN ISOLATION LEVEL SERIALIZABLE", false),
        ("BEGIN", true),
    ] {
        let mut project = pool.begin_with(begin).await.unwrap();
        let order = site.order(kept, gone);
        let merged = store
            .db()
            .in_identity(&mut project, async |tx| {
                merge(tx, &order, &agreed, allowed()).await
            })
            .await;
        if allowed_here {
            merged.unwrap();
            project.commit().await.unwrap();
        } else {
            assert!(matches!(merged, Err(AuthError::InvalidConfig(_))));
            project.rollback().await.unwrap();
        }
    }
    assert_eq!(status(&site, gone).await, PersonStatus::Merged);
}

/// Real `hold_person_here` races with real `store::merge` and `store::separate` in both orders and
/// for both UUID orderings (`kept < gone` and `kept > gone`), serializing cleanly without deadlock.
#[tokio::test]
async fn hold_person_here_and_real_merge_and_separate_serialize_without_deadlock() {
    let site = Site::start().await;
    let here = site.organizations[0];
    let project = site.database.pool(PROJECT_APP, 4).await;
    let shared = site.database.connect_shared(&site.target, &project).await;

    for round in 0..4 {
        let one = site.person(&format!("hold-one-{round}")).await.person_id;
        let other = site.person(&format!("hold-other-{round}")).await.person_id;
        let (kept, gone) = if round % 2 == 0 {
            (one, other)
        } else {
            (other, one)
        };
        let order = site.order(kept, gone);
        let plan = site.plan(kept, gone).await.unwrap();
        let agreed = agreement(plan.draft().fingerprint());

        let merged_id = if round < 2 {
            // Project holds `gone` first: real `merge` waits until project commits, then succeeds.
            let mut tx = project.begin().await.unwrap();
            let now = shared
                .db()
                .in_tenant(&mut tx, here, async |module| {
                    hold_person_here(module, gone).await
                })
                .await
                .unwrap();
            assert_eq!(now, PersonNow::Same { blocked: false });
            let started = Instant::now();
            let (merged, ()) = tokio::join!(site.store.merge(order, agreed, allowed()), async {
                sleep(HOLD).await;
                tx.commit().await.unwrap();
            });
            assert!(started.elapsed() >= HOLD);
            merged.unwrap().record.id
        } else {
            // Real `merge` runs first: `hold_person_here` waits until commit and sees `Merged`.
            let mut first = site.store.db().identity_write().await.unwrap();
            let merged = merge(&mut first, &order, &agreed, allowed()).await.unwrap();
            let mut tx = project.begin().await.unwrap();
            let started = Instant::now();
            let (now, ()) = tokio::join!(
                shared.db().in_tenant(&mut tx, here, async |module| {
                    hold_person_here(module, gone).await
                }),
                async {
                    sleep(HOLD).await;
                    first.commit().await.unwrap();
                }
            );
            assert!(started.elapsed() >= HOLD);
            assert_eq!(
                now.unwrap(),
                PersonNow::Merged {
                    into: kept,
                    blocked: false,
                }
            );
            tx.commit().await.unwrap();
            merged.record.id
        };

        let by = site.administrator();
        let undo_plan = site
            .store
            .plan_separation(merged_id, by.clone())
            .await
            .unwrap();
        let fp = undo_plan.fingerprint().clone();

        if round % 2 == 0 {
            // Project holds merged `gone` first: real `separate` waits until commit, then succeeds.
            let mut tx = project.begin().await.unwrap();
            let now = shared
                .db()
                .in_tenant(&mut tx, here, async |module| {
                    hold_person_here(module, gone).await
                })
                .await
                .unwrap();
            assert_eq!(
                now,
                PersonNow::Merged {
                    into: kept,
                    blocked: false,
                }
            );
            let started = Instant::now();
            let (separated, ()) = tokio::join!(site.store.separate(merged_id, by, fp), async {
                sleep(HOLD).await;
                tx.commit().await.unwrap();
            });
            assert!(started.elapsed() >= HOLD);
            separated.unwrap();
        } else {
            // Real `separate` runs first: `hold_person_here` waits and sees `Same` again.
            let mut first = site.store.db().identity_write().await.unwrap();
            separate(&mut first, merged_id, &by, &fp).await.unwrap();
            let mut tx = project.begin().await.unwrap();
            let started = Instant::now();
            let (now, ()) = tokio::join!(
                shared.db().in_tenant(&mut tx, here, async |module| {
                    hold_person_here(module, gone).await
                }),
                async {
                    sleep(HOLD).await;
                    first.commit().await.unwrap();
                }
            );
            assert!(started.elapsed() >= HOLD);
            assert_eq!(now.unwrap(), PersonNow::Same { blocked: false });
            tx.commit().await.unwrap();
        }
    }
}
