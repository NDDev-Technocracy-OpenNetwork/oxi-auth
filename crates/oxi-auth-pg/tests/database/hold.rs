//! A project holds a person while it writes its own rows, and what happens to the person meanwhile.
//!
//! Each race is played both ways: the project first, and the other one first.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, SubsecRound, Utc};
use oxi_auth_core::code::Code;
use oxi_auth_core::erasure::{By, Grace, SealWith};
use oxi_auth_core::people::{Member, PersonNow};
use oxi_auth_core::ports::{ErasureAsk, ErasureStore, ImportWaitingErasure, PeopleStore};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};
use tokio::time::sleep;
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, Target, code, member, run, tenant};
use crate::store::{
    hold_people_here, hold_person_here, import_waiting_erasures, request_erasure,
    sign_out_everywhere,
};
use crate::{AuthTx, Identity, IsolationRule, PgAuthStore};

/// Long enough for the second connection to come to the lock.
const PAUSE: Duration = Duration::from_millis(300);

/// Two organizations of one project. The project works on a login of its own.
struct Site {
    target: Target,
    store: PgAuthStore,
    project: PgPool,
    here: Uuid,
    there: Uuid,
    database: Database,
}

impl Site {
    async fn start() -> Self {
        Self::of(Target::reader()).await
    }

    async fn of(target: Target) -> Self {
        let database = Database::with(&target).await;
        let project = database.pool(PROJECT_APP, 4).await;
        let store = database.connect_shared(&target, &project).await;
        let (here, there) = (tenant(&store).await, tenant(&store).await);
        Self {
            database,
            target,
            store,
            project,
            here,
            there,
        }
    }

    async fn person(&self, name: &str) -> Member {
        member(&self.store, self.here, name).await
    }

    /// What a room of the project does first.
    async fn hold(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        organization: Uuid,
        person: Uuid,
    ) -> AuthResult<PersonNow> {
        self.store
            .db()
            .in_tenant(tx, organization, async |module| {
                hold_person_here(module, person).await
            })
            .await
    }

    async fn now(&self, organization: Uuid, person: Uuid) -> AuthResult<PersonNow> {
        let mut tx = self.project.begin().await.unwrap();
        let now = self.hold(&mut tx, organization, person).await;
        tx.commit().await.unwrap();
        now
    }

    async fn identity(&self) -> AuthTx<'static, Identity> {
        self.store.db().identity_write().await.unwrap()
    }
}

async fn change(tx: &mut AuthTx<'_, Identity>, sql: String) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(tx.conn())
        .await
        .map(|_| ())
}

/// Join `gone` into `kept` the way the module does: both locked by number, the membership moved or
/// ended.
async fn join(
    tx: &mut AuthTx<'_, Identity>,
    kept: Uuid,
    gone: Uuid,
    here: Uuid,
) -> Result<(), sqlx::Error> {
    let sql = format!(
        "SELECT FROM person WHERE id IN ('{kept}', '{gone}') ORDER BY id FOR NO KEY UPDATE;
         UPDATE person SET status = 'merged', merged_into = '{kept}' WHERE id = '{gone}';
         UPDATE membership SET person_id = '{kept}' WHERE person_id = '{gone}'
             AND NOT EXISTS (SELECT FROM membership own
                             WHERE own.person_id = '{kept}' AND own.tenant_id = '{here}');
         UPDATE membership SET status = 'ended', ended_at = now()
         WHERE person_id = '{gone}' AND status <> 'ended';"
    );
    change(tx, sql).await
}

async fn separate(tx: &mut AuthTx<'_, Identity>, kept: Uuid, gone: Uuid) {
    let sql = format!(
        "SELECT FROM person WHERE id IN ('{kept}', '{gone}') ORDER BY id FOR NO KEY UPDATE;
         UPDATE person SET status = 'active', merged_into = NULL WHERE id = '{gone}';"
    );
    change(tx, sql).await.unwrap();
}

async fn leave(tx: &mut AuthTx<'_, Identity>, person: Uuid) -> Result<(), sqlx::Error> {
    let sql = format!("UPDATE person SET status = 'leaving' WHERE id = '{person}'");
    change(tx, sql).await
}

#[tokio::test]
async fn every_state_of_a_person_has_an_answer() {
    let site = Site::start().await;
    let (anna, old) = (site.person("anna").await, site.person("old").await);
    let (anna, old) = (anna.person_id, old.person_id);
    let same = PersonNow::Same { blocked: false };
    assert_eq!(site.now(site.here, anna).await.unwrap(), same);
    site.store.block_person(anna, Utc::now()).await.unwrap();
    let blocked = PersonNow::Same { blocked: true };
    assert_eq!(site.now(site.here, anna).await.unwrap(), blocked);

    let mut tx = site.identity().await;
    join(&mut tx, anna, old, site.here).await.unwrap();
    tx.commit().await.unwrap();
    let merged = PersonNow::Merged {
        into: anna,
        blocked: true,
    };
    assert_eq!(site.now(site.here, old).await.unwrap(), merged);

    let mut tx = site.identity().await;
    leave(&mut tx, anna).await.unwrap();
    tx.commit().await.unwrap();
    // Whichever number the project knows, it is the same person who leaves.
    for asked in [anna, old] {
        let leaving = PersonNow::Leaving {
            record: anna,
            until: None,
        };
        assert_eq!(site.now(site.here, asked).await.unwrap(), leaving);
    }
    let mut tx = site.identity().await;
    let sql = format!("UPDATE person SET status = 'erased' WHERE id = '{anna}'");
    change(&mut tx, sql).await.unwrap();
    tx.commit().await.unwrap();
    for asked in [anna, old] {
        assert_eq!(site.now(site.here, asked).await.unwrap(), PersonNow::Erased);
    }
}

/// A chain of three with the numbers in every order, and several people in one call.
#[tokio::test]
async fn a_chain_leads_to_the_one_who_stayed() {
    let site = Site::start().await;
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let mut people = Vec::new();
        for number in 0..4 {
            let name = format!("p{}{number}", order[0]);
            people.push(site.person(&name).await.person_id);
        }
        let [a, b, c] = order.map(|number| people[number]);
        for (kept, gone) in [(b, c), (a, b)] {
            let mut tx = site.identity().await;
            join(&mut tx, kept, gone, site.here).await.unwrap();
            tx.commit().await.unwrap();
        }
        let mut tx = site.project.begin().await.unwrap();
        let (asked, here) = ([c, people[3], b, a, Uuid::now_v7()], site.here);
        let held = site
            .store
            .db()
            .in_tenant(&mut tx, here, async |module| {
                hold_people_here(module, &asked).await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let same = PersonNow::Same { blocked: false };
        let merged = PersonNow::Merged {
            into: a,
            blocked: false,
        };
        let expected = [(a, same), (b, merged), (c, merged), (people[3], same)];
        assert_eq!(held, expected.into_iter().collect());
    }
}

#[tokio::test]
async fn an_order_and_a_merge_wait_for_each_other() {
    let site = Site::start().await;
    for round in 0..4 {
        let (one, other) = (
            site.person(&format!("one{round}")).await.person_id,
            site.person(&format!("other{round}")).await.person_id,
        );
        // Either of the two may have the smaller number.
        let (kept, gone) = if round % 2 == 0 {
            (one, other)
        } else {
            (other, one)
        };
        if round < 2 {
            // The order was faster: the merge waits until it is written.
            let mut order = site.project.begin().await.unwrap();
            let now = site.hold(&mut order, site.here, gone).await.unwrap();
            assert_eq!(now, PersonNow::Same { blocked: false });
            let mut merge = site.identity().await;
            let started = Instant::now();
            let (joined, ()) = tokio::join!(join(&mut merge, kept, gone, site.here), async {
                sleep(PAUSE).await;
                order.commit().await.unwrap();
            });
            joined.unwrap();
            assert!(started.elapsed() >= PAUSE);
            merge.commit().await.unwrap();
        } else {
            // The merge was faster: the order waits and goes to the one who stayed.
            let mut merge = site.identity().await;
            join(&mut merge, kept, gone, site.here).await.unwrap();
            let mut order = site.project.begin().await.unwrap();
            let (now, ()) = tokio::join!(site.hold(&mut order, site.here, gone), async {
                sleep(PAUSE).await;
                merge.commit().await.unwrap();
            });
            let merged = PersonNow::Merged {
                into: kept,
                blocked: false,
            };
            assert_eq!(now.unwrap(), merged);
            // The one who stayed is held as well: nobody erases them under the order.
            let mut erasure = site.identity().await;
            let (left, ()) = tokio::join!(leave(&mut erasure, kept), async {
                sleep(PAUSE).await;
                order.commit().await.unwrap();
            });
            left.unwrap();
        }
    }
}

#[tokio::test]
async fn an_order_and_an_undo_wait_for_each_other() {
    let site = Site::start().await;
    for faster in ["order", "undo"] {
        let kept = site.person(&format!("kept{faster}")).await.person_id;
        let gone = site.person(&format!("gone{faster}")).await.person_id;
        let mut merge = site.identity().await;
        join(&mut merge, kept, gone, site.here).await.unwrap();
        merge.commit().await.unwrap();
        let merged = PersonNow::Merged {
            into: kept,
            blocked: false,
        };
        let mut order = site.project.begin().await.unwrap();
        let mut undo = site.identity().await;
        if faster == "order" {
            let now = site.hold(&mut order, site.here, gone).await.unwrap();
            assert_eq!(now, merged);
            let started = Instant::now();
            tokio::join!(separate(&mut undo, kept, gone), async {
                sleep(PAUSE).await;
                order.commit().await.unwrap();
            });
            assert!(started.elapsed() >= PAUSE);
            undo.commit().await.unwrap();
        } else {
            separate(&mut undo, kept, gone).await;
            let (now, ()) = tokio::join!(site.hold(&mut order, site.here, gone), async {
                sleep(PAUSE).await;
                undo.commit().await.unwrap();
            });
            assert_eq!(now.unwrap(), PersonNow::Same { blocked: false });
        }
    }
}

#[tokio::test]
async fn an_order_and_the_beginning_of_an_erasure_wait_for_each_other() {
    let site = Site::start().await;
    let (anna, bob) = (site.person("anna").await, site.person("bob").await);
    let mut order = site.project.begin().await.unwrap();
    site.hold(&mut order, site.here, anna.person_id)
        .await
        .unwrap();
    let mut erasure = site.identity().await;
    let started = Instant::now();
    let (left, ()) = tokio::join!(leave(&mut erasure, anna.person_id), async {
        sleep(PAUSE).await;
        order.commit().await.unwrap();
    });
    left.unwrap();
    assert!(started.elapsed() >= PAUSE);
    erasure.commit().await.unwrap();

    let mut erasure = site.identity().await;
    leave(&mut erasure, bob.person_id).await.unwrap();
    let mut order = site.project.begin().await.unwrap();
    let (now, ()) = tokio::join!(site.hold(&mut order, site.here, bob.person_id), async {
        sleep(PAUSE).await;
        erasure.commit().await.unwrap();
    });
    let leaving = PersonNow::Leaving {
        record: bob.person_id,
        until: None,
    };
    assert_eq!(now.unwrap(), leaving);
}

#[tokio::test]
async fn an_order_and_signing_out_everywhere_wait_for_each_other() {
    let site = Site::start().await;
    let anna = site.person("anna").await.person_id;
    let mut order = site.project.begin().await.unwrap();
    site.hold(&mut order, site.here, anna).await.unwrap();
    let started = Instant::now();
    let (signed_out, ()) = tokio::join!(site.store.sign_out_everywhere(anna, Utc::now()), async {
        sleep(PAUSE).await;
        order.commit().await.unwrap();
    });
    signed_out.unwrap();
    assert!(started.elapsed() >= PAUSE);

    let mut out = site.identity().await;
    sign_out_everywhere(&mut out, anna, Utc::now())
        .await
        .unwrap();
    let mut order = site.project.begin().await.unwrap();
    let started = Instant::now();
    let (now, ()) = tokio::join!(site.hold(&mut order, site.here, anna), async {
        sleep(PAUSE).await;
        out.commit().await.unwrap();
    });
    assert_eq!(now.unwrap(), PersonNow::Same { blocked: false });
    assert!(started.elapsed() >= PAUSE);
}

/// Two orders about one person do not wait for each other. A lock that does not come within two
/// seconds is an answer, and the transaction of the project goes on.
#[tokio::test]
async fn orders_share_a_person_and_nobody_waits_for_ever() {
    let site = Site::start().await;
    let anna = site.person("anna").await.person_id;
    let mut one = site.project.begin().await.unwrap();
    let mut other = site.project.begin().await.unwrap();
    for order in [&mut one, &mut other] {
        site.hold(order, site.here, anna).await.unwrap();
    }
    one.commit().await.unwrap();
    other.commit().await.unwrap();

    let mut slow = site.identity().await;
    leave(&mut slow, anna).await.unwrap();
    let mut order = site.project.begin().await.unwrap();
    let started = Instant::now();
    let now = site.hold(&mut order, site.here, anna).await;
    assert!(matches!(now, Err(AuthError::Busy)), "{now:?}");
    let waited = started.elapsed();
    assert!(
        (Duration::from_secs(2)..Duration::from_secs(4)).contains(&waited),
        "{waited:?}"
    );
    let alive: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *order)
        .await
        .unwrap();
    assert_eq!(alive, 1);
}

/// Somebody else joins the person while the order waits, into a smaller number than the one held:
/// everything is given back and taken in the right order.
#[tokio::test]
async fn a_new_number_on_the_way_starts_it_over() {
    let site = Site::start().await;
    let small = site.person("small").await.person_id;
    let large = site.person("large").await.person_id;
    assert!(small < large);
    let mut merge = site.identity().await;
    join(&mut merge, small, large, site.here).await.unwrap();
    let mut order = site.project.begin().await.unwrap();
    let (now, ()) = tokio::join!(site.hold(&mut order, site.here, large), async {
        sleep(PAUSE).await;
        merge.commit().await.unwrap();
    });
    let merged = PersonNow::Merged {
        into: small,
        blocked: false,
    };
    assert_eq!(now.unwrap(), merged);
    // Both are held by the order and by nobody else.
    for person in [small, large] {
        let mut other = site.identity().await;
        let sql = format!("SELECT FROM person WHERE id = '{person}' FOR NO KEY UPDATE NOWAIT");
        assert_eq!(code(change(&mut other, sql).await), "55P03");
    }
}

/// The record that stayed was a stranger here until the membership came over. The project still
/// writes the old number, which has no membership of its own any more.
#[tokio::test]
async fn an_old_number_is_known_by_the_membership_that_moved() {
    let site = Site::start().await;
    let kept = member(&site.store, site.there, "kept").await.person_id;
    let gone = site.person("gone").await.person_id;
    let mut merge = site.identity().await;
    join(&mut merge, kept, gone, site.here).await.unwrap();
    merge.commit().await.unwrap();
    let mut order = site.project.begin().await.unwrap();
    let merged = PersonNow::Merged {
        into: kept,
        blocked: false,
    };
    let now = site.hold(&mut order, site.here, gone).await.unwrap();
    assert_eq!(now, merged);
    for person in [kept, gone] {
        let mut other = site.identity().await;
        let sql = format!("SELECT FROM person WHERE id = '{person}' FOR NO KEY UPDATE NOWAIT");
        assert_eq!(code(change(&mut other, sql).await), "55P03");
    }
}

#[tokio::test]
async fn another_organization_learns_nothing_and_holds_nobody() {
    let site = Site::start().await;
    let (anna, old) = (site.person("anna").await, site.person("old").await);
    let mut merge = site.identity().await;
    join(&mut merge, anna.person_id, old.person_id, site.here)
        .await
        .unwrap();
    merge.commit().await.unwrap();
    for stranger in [anna.person_id, old.person_id, Uuid::now_v7()] {
        let now = site.now(site.there, stranger).await;
        assert!(matches!(now, Err(AuthError::NotFound(_))), "{now:?}");
        let mut order = site.project.begin().await.unwrap();
        let db = site.store.db();
        // Not an error for several people, so the transaction goes on with whatever it has locked.
        let held = db.in_tenant(&mut order, site.there, async |module| {
            hold_people_here(module, &[stranger]).await
        });
        assert!(held.await.unwrap().is_empty());
        // Nothing is locked either: the difference would tell that the person exists.
        let mut other = site.identity().await;
        let sql = format!("SELECT FROM person WHERE id = '{stranger}' FOR UPDATE NOWAIT");
        change(&mut other, sql).await.unwrap();
    }
    // Somebody who has left is still known: there are old rows about them.
    let ended = format!(
        "UPDATE auth_reader.membership SET status = 'ended', ended_at = now()
         WHERE person_id = '{}'",
        anna.person_id
    );
    run(&site.database.superuser().await, ended).await;
    let same = PersonNow::Same { blocked: false };
    assert_eq!(site.now(site.here, anna.person_id).await.unwrap(), same);

    // The identity mode has locks of its own, and nobody else may call the function.
    let mut tx = site.identity().await;
    let call = "SELECT * FROM hold_people('{}')".to_owned();
    assert_eq!(code(change(&mut tx, call).await), "42501");
}

/// The setting of the organization has the name the project gave it, and the migrator has put it
/// into the function. A project that says otherwise does not start.
#[tokio::test]
async fn the_function_reads_the_organization_the_row_rules_read() {
    let mut target = Target::reader();
    target.rule = target.rule.with_setting("app.site_id").unwrap();
    let site = Site::of(target).await;
    let anna = site.person("anna").await.person_id;
    let same = PersonNow::Same { blocked: false };
    assert_eq!(site.now(site.here, anna).await.unwrap(), same);
    assert!(site.now(site.there, anna).await.is_err());

    let superuser = site.database.superuser().await;
    for damage in [
        "COMMENT ON FUNCTION auth_reader.hold_people(uuid[]) IS 'reads app.other'",
        "COMMENT ON FUNCTION auth_reader.hold_people(uuid[]) IS NULL",
        "DROP POLICY function_scope ON auth_reader.person",
        "ALTER POLICY function_scope ON auth_reader.membership USING (false)",
        "DROP POLICY function_scope ON auth_reader.erasure_request",
    ] {
        run(&superuser, damage).await;
        let started = site.store.verify_readiness().await;
        assert!(started.is_err(), "{damage}");
        site.database.migrate(&site.target).await;
        site.store.verify_readiness().await.unwrap();
    }
}

/// A condition of the project narrows this answer as it narrows every other.
#[tokio::test]
async fn the_condition_of_the_project_holds_here_too() {
    let mut target = Target::reader();
    let rule = IsolationRule::new(target.rule.tenant_role(), target.rule.identity_role());
    target.rule = rule
        .unwrap()
        .with_condition("(SELECT current_setting('app.open', true) = 'yes')")
        .unwrap();
    let site = Site::of(target).await;
    let anna = site.person("anna").await.person_id;
    for (open, known) in [("no", false), ("yes", true)] {
        let mut order = site.project.begin().await.unwrap();
        sqlx::query("SELECT set_config('app.open', $1, true)")
            .bind(open)
            .execute(&mut *order)
            .await
            .unwrap();
        let now = site.hold(&mut order, site.here, anna).await;
        assert_eq!(now.is_ok(), known, "{now:?}");
    }
}

/// A project under a stricter level gets no stale answer: the module does not work there at all.
#[tokio::test]
async fn a_stricter_transaction_is_never_told_the_past() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let mut order = site
        .project
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .unwrap();
    // The view of this transaction starts here.
    sqlx::query("SELECT 1 FROM pg_class LIMIT 1")
        .execute(&mut *order)
        .await
        .unwrap();
    let mut merge = site.identity().await;
    join(&mut merge, kept.person_id, gone.person_id, site.here)
        .await
        .unwrap();
    merge.commit().await.unwrap();
    let now = site.hold(&mut order, site.here, gone.person_id).await;
    assert!(matches!(now, Err(AuthError::InvalidConfig(_))), "{now:?}");
}

/// Real erasure requests report their return deadline (`until`) through `hold_people`, both
/// directly and through a merged record, serialize cleanly against project transactions, and stop
/// reporting a return deadline once sealed past `Stage::Waiting`.
#[tokio::test]
async fn leaving_person_reports_erasure_return_deadline() {
    let site = Site::start().await;
    let now = Utc::now().trunc_subsecs(6);
    let (anna, old) = (site.person("anna").await, site.person("old").await);
    let (anna, old) = (anna.person_id, old.person_id);
    let mut merge = site.identity().await;
    join(&mut merge, anna, old, site.here).await.unwrap();
    merge.commit().await.unwrap();

    // Race: `request_erasure` commits while `hold_person_here` waits on the person lock, and the
    // project immediately sees `Leaving { record, until: Some(expected_until) }`.
    let grace = ChronoDuration::hours(48);
    let expected_until = now + grace;
    let erasure_id = Uuid::new_v4();
    let mut erasure_tx = site.identity().await;
    request_erasure(
        &mut erasure_tx,
        ErasureAsk {
            id: erasure_id,
            person: anna,
            by: By::Operator,
            grace: Grace::Lasts(grace),
            due_by: None,
        },
        now,
    )
    .await
    .unwrap();
    let mut order = site.project.begin().await.unwrap();
    let (held, ()) = tokio::join!(site.hold(&mut order, site.here, old), async {
        sleep(PAUSE).await;
        erasure_tx.commit().await.unwrap();
    });
    assert_eq!(
        held.unwrap(),
        PersonNow::Leaving {
            record: anna,
            until: Some(expected_until),
        }
    );
    order.commit().await.unwrap();

    // Both the kept id and the merged id report the same return deadline.
    for asked in [anna, old] {
        assert_eq!(
            site.now(site.here, asked).await.unwrap(),
            PersonNow::Leaving {
                record: anna,
                until: Some(expected_until),
            }
        );
    }

    // `erase_now` moves the return deadline to `now`, which `hold_people` sees right away.
    let drop_at = now + ChronoDuration::hours(1);
    site.store
        .erase_now(erasure_id, By::Operator, drop_at)
        .await
        .unwrap();
    assert_eq!(
        site.now(site.here, anna).await.unwrap(),
        PersonNow::Leaving {
            record: anna,
            until: Some(drop_at),
        }
    );

    // Once sealed (past the point of no return), `until` becomes `None`.
    site.store
        .seal_erasure(
            erasure_id,
            SealWith {
                kept: anna,
                joined: vec![old],
                people: Code::new("reader").unwrap(),
                project: BTreeMap::from([(anna, BTreeMap::new()), (old, BTreeMap::new())]),
            },
            drop_at,
        )
        .await
        .unwrap();
    assert_eq!(
        site.now(site.here, anna).await.unwrap(),
        PersonNow::Leaving {
            record: anna,
            until: None,
        }
    );

    // Imported waiting requests also expose their explicit `until`, and `give_back` clears it.
    let bob = site.person("bob").await.person_id;
    let imported_id = Uuid::new_v4();
    let explicit_until = now + ChronoDuration::days(14);
    let mut import_tx = site.identity().await;
    import_waiting_erasures(
        &mut import_tx,
        &[ImportWaitingErasure {
            id: imported_id,
            person: bob,
            asked_at: now - ChronoDuration::days(16),
            until: explicit_until,
            due_by: None,
        }],
        now,
    )
    .await
    .unwrap();
    import_tx.commit().await.unwrap();
    assert_eq!(
        site.now(site.here, bob).await.unwrap(),
        PersonNow::Leaving {
            record: bob,
            until: Some(explicit_until),
        }
    );
    site.store.give_back(imported_id, now).await.unwrap();
    assert_eq!(
        site.now(site.here, bob).await.unwrap(),
        PersonNow::Same { blocked: false }
    );
}
