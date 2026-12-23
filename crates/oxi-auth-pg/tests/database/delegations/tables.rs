//! What the tables refuse by themselves, whatever the code above them does, and what a transaction
//! of the project keeps.

use oxi_auth_core::delegation::{Asker, EndReason, RejectionAnswer};
use oxi_auth_core::ports::{
    AgentStore, ByServer, DelegationStore, NewAgent, OutboxStore, PlaceSpec,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::AssertSqlSafe;

use super::commands::{Claim, Request, SERVICE, Submission};
use super::site::{Ground, Site};
use super::store::accepted;
use crate::database_tests::support::code;
use crate::store::{accept_result, delegate, move_place, put_places, suspend_place};

fn request(id: u32, subject: usize) -> Request {
    Request {
        id,
        subject,
        person: 31,
        agent: 41,
        codes: vec!["work.do"],
        until: 5,
        fresh: false,
    }
}

const fn person(command: u8, parent: Option<(i64, u8)>, result: u8) -> Submission {
    Submission {
        subject: 0,
        who: Claim::Person(31),
        command,
        parent,
        result,
    }
}

/// Two delegations of the first subject, the second one works, and two receipts.
async fn worked<'g>(ground: &'g Ground) -> Site<'g> {
    let site = ground.site().await;
    site.issue(&request(1_000, 0)).await.unwrap();
    site.submit(&person(1, None, 1)).await.unwrap();
    site.submit(&person(2, Some((1, 1)), 2)).await.unwrap();
    site.issue(&request(1_001, 0)).await.unwrap();
    site
}

/// SQLSTATE of a statement of the first organization, or of the identity mode.
async fn refused(site: &Site<'_>, identity: bool, sql: &str) -> String {
    let sql = sql
        .replace("{tenant}", &format!("'{}'", site.id(1)))
        .replace("{other}", &format!("'{}'", site.id(2)))
        .replace("{ended}", &format!("'{}'", site.id(1_000)))
        .replace("{active}", &format!("'{}'", site.id(1_001)))
        .replace("{member}", &format!("'{}'", site.inside(1, 31)))
        .replace("{agent}", &format!("'{}'", site.id(41)))
        .replace(
            "{subject}",
            &format!(
                "(SELECT id FROM delegation_subject WHERE tenant_id = '{}')",
                site.id(1)
            ),
        );
    let db = site.ground.store.db();
    let sql = AssertSqlSafe(sql);
    if identity {
        let mut tx = db.identity_write().await.unwrap();
        code(sqlx::raw_sql(sql).execute(tx.conn()).await)
    } else {
        let mut tx = db.tenant_write(site.id(1)).await.unwrap();
        code(sqlx::raw_sql(sql).execute(tx.conn()).await)
    }
}

const NO_RIGHT: &str = "42501";
const NO_SUCH_ROW: &str = "23503";
const TAKEN: &str = "23505";
const WRONG: &str = "23514";

#[tokio::test]
async fn what_was_written_stays_and_what_ended_stays_ended() {
    let ground = Ground::start().await;
    let site = worked(&ground).await;
    for sql in [
        "UPDATE delegation SET expires_at = now() + interval '1 year'",
        "UPDATE delegation SET permissions = '{everything}'",
        "DELETE FROM delegation",
        "UPDATE delegation_end SET reason = 'revoked', replaced_by = NULL",
        "DELETE FROM delegation_end",
        "UPDATE subject_receipt SET result = sha256('x')",
        "DELETE FROM subject_receipt",
        "DELETE FROM delegation_subject",
    ] {
        assert_eq!(refused(&site, false, sql).await, NO_RIGHT, "{sql}");
        assert_eq!(refused(&site, true, sql).await, NO_RIGHT, "{sql}");
    }
    for sql in [
        // The subject keeps its name, and its project cannot tell that events were not written.
        "UPDATE delegation_subject SET key = 'another'",
        "UPDATE event_outbox SET delivered_at = now()",
        "DELETE FROM event_outbox",
    ] {
        assert_eq!(refused(&site, false, sql).await, NO_RIGHT, "{sql}");
    }
    // The identity mode ends work and starts none.
    for sql in [
        "INSERT INTO delegation (id, tenant_id, subject_id, generation, delegator_membership_id,
                                 agent_id, permissions, issued_at, expires_at)
         VALUES (uuidv7(), {tenant}, {subject}, 3, {member}, {agent}, '{work.do}', now(),
                 now() + interval '1 hour')",
        "UPDATE delegation_subject SET last_generation = 9",
        "UPDATE delegation_subject SET accepted_number = 9",
        "SELECT number FROM subject_receipt",
    ] {
        assert_eq!(refused(&site, true, sql).await, NO_RIGHT, "{sql}");
    }
}

#[tokio::test]
async fn a_chain_has_no_gap_no_fork_and_one_beginning() {
    let ground = Ground::start().await;
    let site = worked(&ground).await;
    let receipt = |values: &str| {
        format!(
            "INSERT INTO subject_receipt (subject_id, tenant_id, number, command, parent_number,
                                          parent_state, result, actor_kind, accepted_at)
             VALUES ({{subject}}, {{tenant}}, {values}, sha256('r'), 'system', now())"
        )
    };
    let (first, second) = (hex(1), hex(2));
    for (values, expected) in [
        ("1, sha256('c'), NULL, NULL".to_owned(), TAKEN),
        (format!("2, sha256('c'), 1, '\\x{first}'"), TAKEN),
        (format!("4, sha256('c'), 2, '\\x{second}'"), WRONG),
        ("3, sha256('c'), NULL, NULL".to_owned(), WRONG),
        (format!("3, sha256('c'), 2, '\\x{first}'"), NO_SUCH_ROW),
        (format!("3, '\\x{first}', 2, '\\x{second}'"), TAKEN),
        (format!("3, 'short', 2, '\\x{second}'"), WRONG),
    ] {
        assert_eq!(
            refused(&site, false, &receipt(&values)).await,
            expected,
            "{values}"
        );
    }
    for (sql, expected) in [
        // The head names exactly the delegation with the last generation, and the last receipt.
        (
            "UPDATE delegation_subject SET active_delegation_id = {ended}",
            NO_SUCH_ROW,
        ),
        (
            "UPDATE delegation_subject SET last_generation = last_generation + 1",
            NO_SUCH_ROW,
        ),
        (
            "UPDATE delegation_subject SET accepted_number = 1",
            NO_SUCH_ROW,
        ),
        (
            "UPDATE delegation_subject SET active_agent_id = NULL",
            WRONG,
        ),
        (
            "INSERT INTO delegation_end (delegation_id, tenant_id, ended_at, reason)
             VALUES ({ended}, {tenant}, now(), 'revoked')",
            TAKEN,
        ),
        (
            "INSERT INTO delegation_end (delegation_id, tenant_id, ended_at, reason)
             VALUES ({active}, {tenant}, now(), 'replaced')",
            WRONG,
        ),
        // An agent is never alone in a receipt.
        (
            "INSERT INTO subject_receipt (subject_id, tenant_id, number, command, parent_number,
                                          parent_state, result, actor_kind, actor_id, accepted_at)
             SELECT id, tenant_id, 3, sha256('c'), accepted_number, accepted_state, sha256('r'),
                    'agent', {agent}, now() FROM delegation_subject",
            WRONG,
        ),
        (
            "INSERT INTO agent (id, tenant_id, name) VALUES (uuidv7(), {other}, 'x')",
            NO_RIGHT,
        ),
        (
            "INSERT INTO event_outbox (id, tenant_id, event, body, at)
             VALUES (uuidv7(), {other}, 'x', '{}', now())",
            NO_RIGHT,
        ),
    ] {
        assert_eq!(refused(&site, false, sql).await, expected, "{sql}");
    }
}

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

/// Somebody wrote the end and forgot the subject. The delegation does not work all the same.
#[tokio::test]
async fn a_subject_that_contradicts_its_delegation_is_not_used() {
    let ground = Ground::start().await;
    let site = worked(&ground).await;
    let sql = format!(
        "INSERT INTO auth_reader.delegation_end (delegation_id, tenant_id, ended_at, reason)
         VALUES ('{}', '{}', now(), 'revoked')",
        site.id(1_001),
        site.id(1)
    );
    crate::database_tests::support::run(&ground.superuser, sql).await;
    let by_the_agent = Submission {
        who: Claim::Agent {
            agent: 41,
            delegation: 1_001,
            generation: 2,
        },
        ..person(3, Some((2, 2)), 3)
    };
    let done = site.submit(&by_the_agent).await;
    assert!(matches!(done, Err(AuthError::Serialization(_))), "{done:?}");
}

/// A newer release ends a delegation for a reason this one does not know.
#[tokio::test]
async fn an_unknown_reason_of_an_end_is_read_as_an_end() {
    let ground = Ground::start().await;
    let site = worked(&ground).await;
    let (id, tenant) = (site.id(1_001), site.id(1));
    crate::database_tests::support::run(
        &ground.superuser,
        format!(
            "INSERT INTO auth_reader.delegation_end (delegation_id, tenant_id, ended_at, reason)
             VALUES ('{id}', '{tenant}', now(), 'agent_replaced_by_robot');
             UPDATE auth_reader.delegation_subject
             SET active_delegation_id = NULL, active_membership_id = NULL, active_agent_id = NULL
             WHERE tenant_id = '{tenant}'"
        ),
    )
    .await;
    let again = site.issue(&request(1_001, 0)).await.unwrap();
    assert!(again.repeated);
    let end = again.value.ended.unwrap();
    assert_eq!(end.reason, EndReason::Unrecognized);
}

#[tokio::test]
async fn organizations_do_not_see_each_other() {
    let ground = Ground::start().await;
    let site = worked(&ground).await;
    let (own, other) = (site.id(1), site.id(2));
    let store = &ground.store;
    let agents = store.agents_of(other).await.unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].row.id, site.id(43));

    // The place and the agent of a neighbour are the same as ones that do not exist.
    let who = site.asker(Claim::Person(31), 0);
    let read = store
        .receipts_after(other, site.name(0), None, 10, who)
        .await;
    assert!(matches!(read, Err(AuthError::NotFound(_))), "{read:?}");
    let foreign = store.disable_agent(other, site.id(41), Asker::System).await;
    assert!(
        matches!(foreign, Err(AuthError::NotFound(_))),
        "{foreign:?}"
    );
    let mut order = site.order(&request(1_002, 0));
    order.agent = site.id(43);
    let answer = refusal(store.delegate(own, order).await);
    assert_eq!(answer, RejectionAnswer::AgentUnavailable);

    // The id of an order of a neighbour is taken, and nothing else is told.
    let mut order = site.order(&request(1_001, 3));
    order.agent = site.id(43);
    let taken = store.delegate(other, order).await;
    assert!(matches!(taken, Err(AuthError::Conflict(_))), "{taken:?}");
}

fn refusal<T: std::fmt::Debug>(result: AuthResult<T>) -> RejectionAnswer {
    match result {
        Err(AuthError::WorkRefused(rejection)) => rejection.for_caller(),
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test]
async fn agents_and_names_are_checked_before_they_are_written() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let (store, tenant) = (&ground.store, site.id(1));
    let agent = |name: &str| NewAgent {
        id: site.id(44),
        name: name.to_owned(),
    };
    for name in ["", "  ", &"a".repeat(101)] {
        let added = store.add_agent(tenant, agent(name), Asker::System).await;
        assert!(
            matches!(added, Err(AuthError::InvalidConfig(_))),
            "{added:?}"
        );
    }
    let longest = crate::test_text::get("wide_character").repeat(100);
    store
        .add_agent(tenant, agent(&longest), Asker::System)
        .await
        .unwrap();
    let again = store.add_agent(tenant, agent("Copy"), Asker::System).await;
    assert!(matches!(again, Err(AuthError::Conflict(_))), "{again:?}");
    assert!(
        store
            .disable_agent(tenant, site.id(44), Asker::System)
            .await
            .unwrap()
    );
    assert!(
        !store
            .disable_agent(tenant, site.id(44), Asker::System)
            .await
            .unwrap()
    );

    let mut order = site.order(&request(1_000, 0));
    order.subject.id = "reader@example.org".to_owned();
    let named = store.delegate(tenant, order).await;
    assert!(
        matches!(named, Err(AuthError::InvalidConfig(_))),
        "{named:?}"
    );
    // A service has no right to take work back, whatever its role says.
    site.issue(&request(1_000, 0)).await.unwrap();
    let by = site.asker(Claim::Service, 0);
    let revoked = store
        .revoke_delegation(tenant, site.name(0), site.id(1_000), 1, by)
        .await;
    assert!(matches!(
        refusal(revoked),
        RejectionAnswer::AccessDenied { .. }
    ));
    assert_eq!(site.inside(1, SERVICE), site.id(1_051));
    // A permission nobody has heard of opens nothing.
    let unknown = store
        .may_work(
            tenant,
            site.name(0),
            "work.fly",
            site.asker(Claim::Person(31), 0),
        )
        .await;
    assert!(matches!(
        refusal(unknown),
        RejectionAnswer::AccessDenied { .. }
    ));
}

/// The project writes its own row next to the receipt: both are there or none.
#[tokio::test]
async fn a_receipt_lives_and_dies_with_the_transaction_of_the_project() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let tenant = site.id(1);
    let db = ground.store.db();
    let by = site.asker(Claim::Person(31), 0);
    let first = Site::command(&person(1, None, 1));
    for keep in [false, true] {
        let mut tx = db.tenant_write(tenant).await.unwrap();
        let order = site.order(&request(1_000, 0));
        let issued = delegate(&mut tx, order).await.unwrap();
        assert!(!issued.repeated);
        let done = accept_result(&mut tx, &site.name(0), "work.do", first, by.clone())
            .await
            .unwrap();
        assert!(!done.repeated);
        if keep {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let events = ground.store.waiting_events(10).await.unwrap();
        assert_eq!(events.len(), usize::from(keep));
    }
    let page = site.read(0, Claim::Service, None, 10).await.unwrap();
    assert_eq!(page.last, Some(accepted((1, 1))));
    assert_eq!(page.receipts.len(), 1);
}

#[tokio::test]
async fn events_wait_until_they_are_delivered() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let (store, tenant) = (&ground.store, site.id(1));
    // The transaction with the earlier position commits later.
    let mut slow = store.db().tenant_write(tenant).await.unwrap();
    let order = site.order(&request(1_000, 0));
    delegate(&mut slow, order).await.unwrap();
    site.issue(&request(1_001, 1)).await.unwrap();
    let early = store.waiting_events(10).await.unwrap();
    assert_eq!(early.len(), 1);
    assert_eq!(early[0].event, "delegation_issued");
    assert_eq!(
        early[0].body["delegation"],
        serde_json::json!(site.id(1_001))
    );
    assert_eq!(early[0].tenant_id, Some(tenant));
    let now = chrono::Utc::now();
    store
        .events_delivered(vec![early[0].id], now)
        .await
        .unwrap();
    slow.commit().await.unwrap();

    let late = store.waiting_events(10).await.unwrap();
    assert_eq!(late.len(), 1);
    assert_eq!(
        late[0].body["delegation"],
        serde_json::json!(site.id(1_000))
    );

    // Only what was delivered is forgotten.
    let later = now + chrono::Duration::seconds(1);
    assert_eq!(store.forget_events(now).await.unwrap(), 0);
    assert_eq!(store.forget_events(later).await.unwrap(), 1);
    assert_eq!(store.waiting_events(10).await.unwrap(), late);
}

/// A branch is closed, and the place of the work is put under it. When the branch opens, the agent
/// must not go on.
#[tokio::test]
async fn work_ends_when_its_place_comes_under_a_closed_one() {
    let ground = Ground::start().await;
    let now = chrono::Utc::now();
    for described in [false, true] {
        let site = ground.site().await;
        let (tenant, closed, place) = (site.id(1), site.id(12), site.id(111));
        site.issue(&request(1_000, 0)).await.unwrap();
        let mut tx = ground.store.db().tenant_write(tenant).await.unwrap();
        suspend_place(&mut tx, ByServer, closed, now).await.unwrap();
        if described {
            let places = [PlaceSpec {
                id: place,
                parent_id: closed,
                kind: "point".to_owned(),
                name: "Moved".to_owned(),
            }];
            put_places(&mut tx, ByServer, &places, now).await.unwrap();
        } else {
            move_place(&mut tx, ByServer, place, closed, now)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        let again = site.issue(&request(1_000, 0)).await.unwrap();
        assert!(again.repeated);
        let end = again.value.ended.unwrap();
        assert_eq!(end.reason, EndReason::PlaceSuspended);
    }
}
