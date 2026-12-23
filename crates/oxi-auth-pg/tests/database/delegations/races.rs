//! Two connections about one subject. The first one stops before it commits, the second one has to
//! wait for it, and then it sees what the first one did.

use std::time::Duration;

use oxi_auth_core::delegation::{AcceptedState, Asker, Cause, RejectionAnswer};
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{
    AgentStore, ByServer, DelegationStore, MembershipStore, PeopleStore, PlaceStore,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::AssertSqlSafe;
use tokio::time::sleep;

use super::commands::{Claim, Request, Submission};
use super::site::{Ground, Site};
use super::store::accepted;
use crate::store::{
    accept_result, add_member, block_person, delegate, disable_agent, suspend_member, suspend_place,
};
use crate::{AuthTx, Identity};

/// Long enough for the second connection to come to the lock.
const HOLD: Duration = Duration::from_millis(300);

fn request(id: u32, agent: u32) -> Request {
    Request {
        id,
        subject: 0,
        person: 31,
        agent,
        codes: vec!["work.do"],
        until: 5,
        fresh: false,
    }
}

fn result_of(who: Claim, command: u8, parent: Option<(i64, u8)>, result: u8) -> Submission {
    Submission {
        subject: 0,
        who,
        command,
        parent,
        result,
    }
}

const fn agent(agent: u32, delegation: u32, generation: i64) -> Claim {
    Claim::Agent {
        agent,
        delegation,
        generation,
    }
}

fn answer<T: std::fmt::Debug>(result: AuthResult<T>) -> RejectionAnswer {
    match result {
        Err(AuthError::WorkRefused(rejection)) => rejection.for_caller(),
        other => panic!("not refused: {other:?}"),
    }
}

/// Reason of the end of every delegation of the site, in the order of generations.
async fn ends(site: &Site<'_>) -> Vec<Option<String>> {
    let sql = format!(
        "SELECT e.reason FROM auth_reader.delegation d
         LEFT JOIN auth_reader.delegation_end e ON e.delegation_id = d.id
         WHERE d.tenant_id = '{}' ORDER BY d.generation",
        site.id(1)
    );
    let ends = sqlx::query_scalar(AssertSqlSafe(sql)).fetch_all(&site.ground.superuser);
    ends.await.unwrap()
}

async fn nobody_works(site: &Site<'_>) {
    let sql = format!(
        "SELECT count(*) FROM auth_reader.delegation_subject
         WHERE tenant_id = '{}' AND active_delegation_id IS NOT NULL",
        site.id(1)
    );
    let active: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
        .fetch_one(&site.ground.superuser)
        .await
        .unwrap();
    assert_eq!(active, 0);
}

fn causes(site: &Site<'_>) -> [(Cause, &'static str); 5] {
    let (person, organization) = (site.id(31), site.id(1));
    [
        (
            Cause::MembershipSuspended {
                person,
                organization,
            },
            "membership_suspended",
        ),
        (
            Cause::MembershipEnded {
                person,
                organization,
            },
            "membership_ended",
        ),
        (Cause::PersonBlocked { person }, "person_blocked"),
        (
            // Above the place of the subject.
            Cause::PlaceSuspended { place: site.id(11) },
            "place_suspended",
        ),
        (
            Cause::AgentDisabled { agent: site.id(41) },
            "agent_disabled",
        ),
    ]
}

async fn stop(site: &Site<'_>, cause: Cause) -> AuthResult<()> {
    let store = &site.ground.store;
    let (tenant, membership, now) = (site.id(1), site.inside(1, 31), chrono::Utc::now());
    match cause {
        Cause::MembershipSuspended { .. } => {
            store
                .suspend_member(ByServer, tenant, membership, now)
                .await
        }
        Cause::MembershipEnded { .. } => store.end_member(ByServer, tenant, membership, now).await,
        Cause::PersonBlocked { person } => store.block_person(person, now).await,
        Cause::PlaceSuspended { place } => store.suspend_place(ByServer, tenant, place, now).await,
        Cause::AgentDisabled { agent } => store
            .disable_agent(tenant, agent, Asker::System)
            .await
            .map(|_| ()),
        Cause::PersonMerged { .. } | Cause::PersonsSeparated { .. } => {
            unreachable!("merges have races of their own")
        }
    }
}

#[tokio::test]
async fn work_handed_out_just_before_a_stop_ends_with_it() {
    let ground = Ground::start().await;
    for number in 0..5 {
        let site = ground.site().await;
        let (cause, reason) = causes(&site)[number];
        let mut first = ground.store.db().tenant_write(site.id(1)).await.unwrap();
        let order = site.order(&request(1_000, 41));
        delegate(&mut first, order).await.unwrap();
        let (stopped, ()) = tokio::join!(stop(&site, cause), async {
            sleep(HOLD).await;
            first.commit().await.unwrap();
        });
        stopped.unwrap();
        assert_eq!(ends(&site).await, [Some(reason.to_owned())]);
        nobody_works(&site).await;
        let late = site
            .submit(&result_of(agent(41, 1_000, 1), 1, None, 1))
            .await;
        assert_eq!(answer(late), RejectionAnswer::DelegationInactive);
    }
}

/// Finish joining only once the block is waiting for this transaction on the person.
async fn wait_for_block(joining: &mut AuthTx<'_, Identity>, pid: i32) {
    let waiting = "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))";
    tokio::time::timeout(Duration::from_secs(2), async {
        while !sqlx::query_scalar::<_, bool>(waiting)
            .bind(pid)
            .fetch_one(joining.conn())
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

async fn work_stays_ended(site: &Site<'_>) {
    assert_eq!(ends(site).await, [Some("person_blocked".to_owned())]);
    nobody_works(site).await;
    let late = site
        .submit(&result_of(agent(41, 1_000, 1), 1, None, 1))
        .await;
    assert_eq!(answer(late), RejectionAnswer::DelegationInactive);
}

#[tokio::test]
async fn a_block_waits_for_a_new_membership_and_checks_the_organizations_again() {
    let ground = Ground::start().await;
    let store = &ground.store;
    for commit in [false, true] {
        let new = ground.site().await;
        let old = ground.site().await;
        let person = old.id(31);
        let tenant = new.id(1);
        let now = chrono::Utc::now();
        let asked = request(1_000, 41);
        old.issue(&asked).await.unwrap();

        let mut joining = store.db().identity_write().await.unwrap();
        let membership = NewMembership {
            tenant_id: tenant,
            requires_second_factor: false,
            role: None,
        };
        let joined = add_member(&mut joining, person, membership, now)
            .await
            .unwrap();
        let mut blocking = store.db().identity_write().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(blocking.conn())
            .await
            .unwrap();
        let (blocked, ()) = tokio::join!(block_person(&mut blocking, person, now), async {
            wait_for_block(&mut joining, pid).await;
            if commit {
                joining.commit().await.unwrap();
            } else {
                joining.rollback().await.unwrap();
            }
        });
        let blocked = blocking.finish(blocked).await;
        if commit {
            assert!(matches!(blocked, Err(AuthError::Busy)), "{blocked:?}");
            assert_eq!(ends(&old).await, [None]);

            // The new organization comes first in lock order. Only a fresh attempt can take it.
            sqlx::query(
                "INSERT INTO auth_reader.role_assignment
                     (id, tenant_id, membership_id, role_id, place_id)
                 SELECT uuidv7(), tenant_id, $2, id, tenant_id FROM auth_reader.role
                 WHERE tenant_id = $1 AND name = 'Everything'",
            )
            .bind(tenant)
            .bind(joined.membership_id)
            .execute(&ground.superuser)
            .await
            .unwrap();
            let mut order = new.order(&asked);
            order.delegator = person;
            store.delegate(tenant, order).await.unwrap();
            store.block_person(person, now).await.unwrap();
        } else {
            blocked.unwrap();
        }
        store.unblock_person(person, now).await.unwrap();
        work_stays_ended(&old).await;
        if commit {
            work_stays_ended(&new).await;
        }
    }
}

#[tokio::test]
async fn no_work_is_handed_out_during_a_stop() {
    let ground = Ground::start().await;
    let now = chrono::Utc::now();
    for number in 0..5 {
        let site = ground.site().await;
        let (tenant, membership) = (site.id(1), site.inside(1, 31));
        let (cause, reason) = causes(&site)[number];
        let db = ground.store.db();
        let asked = request(1_000, 41);
        let hold = |result: AuthResult<()>| async move {
            result.unwrap();
            sleep(HOLD).await;
        };
        let issued = if let Cause::PersonBlocked { person } = cause {
            let mut first = db.identity_write().await.unwrap();
            let stopped = block_person(&mut first, person, now).await;
            let (issued, ()) = tokio::join!(site.issue(&asked), async {
                hold(stopped).await;
                first.commit().await.unwrap();
            });
            issued
        } else {
            let mut first = db.tenant_write(tenant).await.unwrap();
            let stopped = match cause {
                Cause::MembershipSuspended { .. } => {
                    suspend_member(&mut first, ByServer, membership, now).await
                }
                Cause::PlaceSuspended { place } => {
                    suspend_place(&mut first, ByServer, place, now).await
                }
                Cause::AgentDisabled { agent } => disable_agent(&mut first, agent, Asker::System)
                    .await
                    .map(|_| ()),
                _ => crate::store::end_member(&mut first, ByServer, membership, now).await,
            };
            let (issued, ()) = tokio::join!(site.issue(&asked), async {
                hold(stopped).await;
                first.commit().await.unwrap();
            });
            issued
        };
        let refused = answer(issued);
        let right = match cause {
            Cause::AgentDisabled { .. } => refused == RejectionAnswer::AgentUnavailable,
            _ => matches!(refused, RejectionAnswer::AccessDenied { .. }),
        };
        assert!(right, "{reason}: {refused:?}");
        assert!(ends(&site).await.is_empty(), "{reason}");
    }
}

#[tokio::test]
async fn a_result_and_a_new_delegation_go_one_after_another() {
    let ground = Ground::start().await;

    // The new delegation is first: the old agent is late.
    let site = ground.site().await;
    let tenant = site.id(1);
    site.issue(&request(1_000, 41)).await.unwrap();
    let mut first = ground.store.db().tenant_write(tenant).await.unwrap();
    let order = site.order(&request(1_001, 42));
    delegate(&mut first, order).await.unwrap();
    let own = result_of(agent(41, 1_000, 1), 1, None, 1);
    let (late, ()) = tokio::join!(site.submit(&own), async {
        sleep(HOLD).await;
        first.commit().await.unwrap();
    });
    assert_eq!(answer(late), RejectionAnswer::DelegationInactive);

    // The result is first: the new agent starts from it.
    let site = ground.site().await;
    let tenant = site.id(1);
    site.issue(&request(1_000, 41)).await.unwrap();
    let mut first = ground.store.db().tenant_write(tenant).await.unwrap();
    accept_result(
        &mut first,
        &site.name(0),
        "work.do",
        Site::command(&own),
        site.asker(own.who, 0),
    )
    .await
    .unwrap();
    let next = request(1_001, 42);
    let (issued, ()) = tokio::join!(site.issue(&next), async {
        sleep(HOLD).await;
        first.commit().await.unwrap();
    });
    assert_eq!(issued.unwrap().value.starts_from, Some(accepted((1, 1))));
}

#[tokio::test]
async fn two_first_commands_about_a_new_subject_both_get_an_answer() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let tenant = site.id(1);
    let mut first = ground.store.db().tenant_write(tenant).await.unwrap();
    let order = site.order(&request(1_000, 41));
    let one = delegate(&mut first, order).await.unwrap();
    let next = request(1_001, 42);
    let (two, ()) = tokio::join!(site.issue(&next), async {
        sleep(HOLD).await;
        first.commit().await.unwrap();
    });
    assert_eq!(
        (one.value.generation, two.unwrap().value.generation),
        (1, 2)
    );
    assert_eq!(ends(&site).await, [Some("replaced".to_owned()), None]);

    // Two first results: the second one learns where to start again.
    let site = ground.site().await;
    let person = |command, result| result_of(Claim::Person(31), command, None, result);
    let (one, two) = (person(1, 1), person(2, 2));
    let (one, two) = tokio::join!(site.submit(&one), site.submit(&two));
    let (won, lost) = if one.is_ok() { (one, two) } else { (two, one) };
    let won = won.unwrap().value;
    assert_eq!(won.number, 1);
    assert_eq!(
        answer(lost),
        RejectionAnswer::StaleParent {
            last: Some(won.accepted())
        }
    );
}

#[tokio::test]
async fn the_same_command_twice_at_once_is_carried_out_once() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let order = request(1_000, 41);
    let (one, two) = tokio::join!(site.issue(&order), site.issue(&order));
    let (one, two) = (one.unwrap(), two.unwrap());
    assert_eq!(one.value, two.value);
    assert!(one.repeated != two.repeated);

    let done = result_of(agent(41, 1_000, 1), 1, None, 1);
    let (one, two) = tokio::join!(site.submit(&done), site.submit(&done));
    let (one, two) = (one.unwrap(), two.unwrap());
    assert_eq!(one.value, two.value);
    assert!(one.repeated != two.repeated);

    // One id for two subjects at once: there is only one row for it.
    let site = ground.site().await;
    let other = Request {
        subject: 1,
        ..order.clone()
    };
    let (one, two) = tokio::join!(site.issue(&order), site.issue(&other));
    assert!(one.is_ok() != two.is_ok(), "{one:?} {two:?}");
    let lost = one.and(two).unwrap_err();
    assert!(
        matches!(lost, AuthError::Conflict(_) | AuthError::WorkRefused(_)),
        "{lost:?}"
    );
    assert_eq!(ends(&site).await.len(), 1);
}

/// The clock is read after the lock: the term ended while the result was waiting.
#[tokio::test]
async fn a_term_that_ends_during_the_wait_is_over() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let tenant = site.id(1);
    let mut order = site.order(&request(1_000, 41));
    order.expires_at = chrono::Utc::now() + chrono::Duration::milliseconds(700);
    ground.store.delegate(tenant, order).await.unwrap();
    let mut first = ground.superuser.begin().await.unwrap();
    sqlx::query("SELECT id FROM auth_reader.delegation_subject WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant)
        .execute(&mut *first)
        .await
        .unwrap();
    let done = result_of(agent(41, 1_000, 1), 1, None, 1);
    let (late, ()) = tokio::join!(site.submit(&done), async {
        sleep(Duration::from_millis(1_200)).await;
        first.commit().await.unwrap();
    });
    assert_eq!(answer(late), RejectionAnswer::DelegationInactive);
}

/// Everybody at once: agents change, results come, a person is suspended and comes back.
#[tokio::test(flavor = "multi_thread")]
async fn a_crowd_leaves_no_gap_and_no_deadlock() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let worker = |worker: u8| {
        let site = &site;
        async move {
            let mut last: Option<AcceptedState> = None;
            for turn in 0..12_u8 {
                let id = 1_000 + u32::from(worker) * 100 + u32::from(turn);
                let who = 41 + u32::from(worker % 2);
                let issued = match site.issue(&request(id, who)).await {
                    Ok(issued) => issued.value,
                    Err(AuthError::WorkRefused(_) | AuthError::Busy) => continue,
                    Err(other) => panic!("{other:?}"),
                };
                let mut done = result_of(
                    agent(who, id, issued.generation),
                    worker * 12 + turn,
                    None,
                    turn,
                );
                last = issued.starts_from.or(last);
                done.parent = last.map(|last| (last.number, last.state.as_bytes()[0]));
                match site.submit(&done).await {
                    Ok(receipt) => last = Some(receipt.value.accepted()),
                    Err(AuthError::WorkRefused(_) | AuthError::Busy) => {}
                    Err(other) => panic!("{other:?}"),
                }
            }
        }
    };
    let stops = async {
        let (tenant, membership) = (site.id(1), site.inside(1, 31));
        for _ in 0..6 {
            sleep(Duration::from_millis(20)).await;
            let now = chrono::Utc::now();
            let store = &ground.store;
            for changed in [
                store
                    .suspend_member(ByServer, tenant, membership, now)
                    .await,
                store.resume_member(ByServer, tenant, membership, now).await,
            ] {
                assert!(
                    matches!(changed, Ok(()) | Err(AuthError::Busy)),
                    "{changed:?}"
                );
            }
        }
    };
    tokio::join!(
        worker(0),
        worker(1),
        worker(2),
        worker(3),
        worker(4),
        worker(5),
        stops
    );
    let whole: (i64, i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT s.last_generation,
               (SELECT count(*) FROM auth_reader.delegation d WHERE d.subject_id = s.id),
               (SELECT count(*) FROM auth_reader.delegation d
                JOIN auth_reader.delegation_end e ON e.delegation_id = d.id
                WHERE d.subject_id = s.id) + (s.active_delegation_id IS NOT NULL)::int,
               coalesce(s.accepted_number, 0),
               (SELECT count(*) FROM auth_reader.subject_receipt r WHERE r.subject_id = s.id)
        FROM auth_reader.delegation_subject s WHERE s.tenant_id = $1
        "#,
    )
    .bind(site.id(1))
    .fetch_one(&ground.superuser)
    .await
    .unwrap();
    let (generation, delegations, ended_or_active, number, receipts) = whole;
    assert_eq!(generation, delegations);
    assert_eq!(delegations, ended_or_active);
    assert_eq!(number, receipts);
    assert!(delegations > 10 && receipts > 0, "{whole:?}");
}
