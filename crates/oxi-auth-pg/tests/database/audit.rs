//! The audit log on a real database: writing, reading, refusals, months.

use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::audit::{
    ActionCode, AuditAbout, AuditActor, AuditCode, AuditEntry, AuditQuery, AuditRecord,
    AuditResult, AuditSubject, Detail,
};
use oxi_auth_core::ports::AuditStore;
use oxi_auth_core::rights::Source;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use super::support::{Database, MIGRATOR, PROJECT_APP, READER_APP, Target, code, run};
use crate::store::record_audit_entry;
use crate::{AuthDb, AuthPools, PgAuthStore, keep_audit_months};

#[path = "../../../oxi-auth-axum/tests/support/log.rs"]
pub(super) mod log;

fn word(text: &str) -> AuditCode {
    AuditCode::try_from(text).unwrap()
}

fn case(id: &str) -> AuditSubject {
    AuditSubject::new("case", id).unwrap()
}

fn entry(tenant: Uuid, action: &str, person: Uuid, at: DateTime<Utc>) -> AuditEntry {
    let action = ActionCode::of_project(action).unwrap();
    AuditEntry::new(
        tenant,
        action,
        AuditResult::Done,
        AuditActor::Person { person },
        at,
    )
}

fn refusal(tenant: Uuid) -> AuditEntry {
    let action = ActionCode::of_project("cases.edited").unwrap();
    let actor = AuditActor::Person {
        person: Uuid::now_v7(),
    };
    AuditEntry::new(tenant, action, AuditResult::Refused, actor, Utc::now())
        .without(word("cases.edit"))
        .because(word("not_granted"))
}

fn all(about: AuditAbout) -> AuditQuery {
    AuditQuery::new(about, 100)
}

struct Site {
    store: PgAuthStore,
    superuser: PgPool,
    tenant: Uuid,
    database: Database,
}

impl Site {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        Self {
            store: database.connect(&target).await.unwrap(),
            superuser: database.superuser().await,
            database,
            tenant: Uuid::now_v7(),
        }
    }

    async fn read(&self, query: AuditQuery) -> Vec<AuditRecord> {
        self.store.read_audit(self.tenant, query).await.unwrap()
    }

    async fn actions(&self, query: AuditQuery) -> Vec<String> {
        let page = self.read(query).await;
        page.into_iter().map(|record| record.action).collect()
    }
}

#[tokio::test]
async fn an_entry_comes_back_as_it_was_written() {
    let site = Site::start().await;
    let [agent, delegator, delegation, session, place, target, row] =
        std::array::from_fn(|_| Uuid::now_v7());
    let written = AuditEntry::new(
        site.tenant,
        ActionCode::of_project("cases.opened").unwrap(),
        AuditResult::Done,
        AuditActor::Agent {
            agent,
            delegator,
            delegation,
        },
        Utc::now(),
    )
    .in_session(Some(session))
    .on_ground(word("cases.view"), Source::Personal { row })
    .at_place(place)
    .with_subject(case("77"))
    .done_to(target)
    .with_detail(word("pages"), Detail::Number(3))
    .unwrap();
    site.store.record(written.clone()).await.unwrap();

    let read = site.read(all(AuditAbout::Everything)).await;
    let expected = AuditRecord {
        id: written.id,
        at: written.at(),
        action: "cases.opened".to_owned(),
        result: "done".to_owned(),
        actor_kind: "agent".to_owned(),
        actor_id: Some(agent),
        on_behalf_of: Some(delegator),
        delegation_id: Some(delegation),
        session_id: Some(session),
        permission: Some("cases.view".to_owned()),
        basis: Some("personal".to_owned()),
        basis_id: Some(row),
        reason: None,
        place_id: Some(place),
        subject_kind: Some("case".to_owned()),
        subject_id: Some("77".to_owned()),
        target_id: Some(target),
        details: serde_json::json!({"pages": 3}),
    };
    assert_eq!(read, [expected]);
    let elsewhere = all(AuditAbout::Everything);
    let other = site.store.read_audit(Uuid::now_v7(), elsewhere).await;
    assert!(
        other.unwrap().is_empty(),
        "another organization sees nothing"
    );
}

#[tokio::test]
async fn each_question_finds_its_own_entries() {
    let site = Site::start().await;
    let [one, two, agent, delegation, hall, desk] = std::array::from_fn(|_| Uuid::now_v7());
    let now = Utc::now();
    let at = |minutes| now - TimeDelta::minutes(minutes);
    let by_agent = AuditEntry::new(
        site.tenant,
        ActionCode::of_project("cases.solved").unwrap(),
        AuditResult::Done,
        AuditActor::Agent {
            agent,
            delegator: one,
            delegation,
        },
        at(3),
    );
    for entry in [
        entry(site.tenant, "cases.opened", one, at(5))
            .with_subject(case("77"))
            .at_place(hall),
        entry(site.tenant, "cases.printed", two, at(4))
            .with_subject(case("77"))
            .at_place(desk),
        by_agent.with_subject(case("78")).at_place(desk),
        entry(site.tenant, "staff.blocked", one, at(2)).done_to(two),
        entry(site.tenant, "cases.opened", two, at(1))
            .with_subject(case("7"))
            .at_place(hall),
    ] {
        site.store.record(entry).await.unwrap();
    }
    for (about, expected) in [
        (
            AuditAbout::Subject(case("77")),
            vec!["cases.printed", "cases.opened"],
        ),
        (
            AuditAbout::DoneBy(one),
            vec!["staff.blocked", "cases.opened"],
        ),
        (AuditAbout::DoneBy(agent), vec!["cases.solved"]),
        (AuditAbout::DoneFor(one), vec!["cases.solved"]),
        (AuditAbout::DoneTo(two), vec!["staff.blocked"]),
        (AuditAbout::DoneTo(one), vec![]),
    ] {
        assert_eq!(
            site.actions(all(about.clone())).await,
            expected,
            "{about:?}"
        );
    }
    let at_places = |about, places: &[Uuid]| AuditQuery {
        places: Some(places.to_vec()),
        ..all(about)
    };
    let seen = |about, places: &[Uuid]| site.actions(at_places(about, places));
    let desk_only = ["cases.solved", "cases.printed"];
    assert_eq!(seen(AuditAbout::Everything, &[desk]).await, desk_only);
    assert_eq!(
        seen(AuditAbout::Everything, &[desk, desk]).await,
        desk_only,
        "no doubles"
    );
    let both = [
        "cases.opened",
        "cases.solved",
        "cases.printed",
        "cases.opened",
    ];
    assert_eq!(
        seen(AuditAbout::Everything, &[hall, desk]).await,
        both,
        "not the placeless one"
    );
    assert_eq!(
        seen(AuditAbout::Subject(case("77")), &[hall]).await,
        ["cases.opened"]
    );
    assert!(seen(AuditAbout::Everything, &[]).await.is_empty());

    // Action, time window, and placeless inclusion combine cleanly with places and about.
    let with_placeless = AuditQuery {
        places: Some(vec![desk]),
        include_placeless: true,
        ..all(AuditAbout::Everything)
    };
    assert_eq!(
        site.actions(with_placeless).await,
        ["staff.blocked", "cases.solved", "cases.printed"]
    );
    let by_action = AuditQuery {
        action: Some(ActionCode::parse("cases.opened").unwrap()),
        ..all(AuditAbout::Everything)
    };
    assert_eq!(
        site.actions(by_action).await,
        ["cases.opened", "cases.opened"]
    );
    let in_window = AuditQuery {
        since: Some(at(4)),
        until: Some(at(2)),
        ..all(AuditAbout::Everything)
    };
    assert_eq!(
        site.actions(in_window).await,
        ["staff.blocked", "cases.solved", "cases.printed"]
    );
    let combined = AuditQuery {
        places: Some(vec![hall]),
        include_placeless: true,
        action: Some(ActionCode::parse("staff.blocked").unwrap()),
        since: Some(at(3)),
        until: Some(at(1)),
        ..all(AuditAbout::DoneBy(one))
    };
    assert_eq!(site.actions(combined).await, ["staff.blocked"]);
}

#[tokio::test]
async fn pages_have_no_gaps_and_no_repeats_within_one_moment() {
    let site = Site::start().await;
    let (person, place) = (Uuid::now_v7(), Uuid::now_v7());
    let now = Utc::now();
    let mut written = Vec::new();
    for number in 0..23 {
        // Every four entries share their moment.
        let at = now - TimeDelta::minutes(number / 4);
        let entry = entry(site.tenant, "cases.opened", person, at)
            .at_place(place)
            .with_subject(case("77"));
        written.push((entry.at(), entry.id));
        site.store.record(entry).await.unwrap();
    }
    written.sort_unstable();
    written.reverse();
    for (about, places, include_placeless) in [
        (AuditAbout::Everything, None, false),
        (AuditAbout::Everything, Some(vec![place]), false),
        (AuditAbout::Everything, Some(vec![place]), true),
        (AuditAbout::Subject(case("77")), None, false),
        (AuditAbout::DoneBy(person), Some(vec![place]), true),
    ] {
        let (mut read, mut before) = (Vec::new(), None);
        loop {
            let page = site
                .read(AuditQuery {
                    about: about.clone(),
                    places: places.clone(),
                    include_placeless,
                    before,
                    ..AuditQuery::new(AuditAbout::Everything, 5)
                })
                .await;
            let Some(last) = page.last() else { break };
            assert!(page.len() <= 5);
            before = Some(last.cursor());
            read.extend(page.iter().map(|record| (record.at, record.id)));
            assert!(read.len() <= written.len(), "a page came again: {about:?}");
        }
        assert_eq!(read, written, "{about:?} {places:?}");
    }
}

#[tokio::test]
async fn words_of_another_release_do_not_spoil_the_page() {
    let site = Site::start().await;
    let tenant = site.tenant;
    run(
        &site.superuser,
        format!(
            "INSERT INTO auth_reader.audit_log
                 (id, tenant_id, at, action, result, actor_kind, basis, basis_id, permission)
             VALUES (uuidv7(), '{tenant}', now(), 'next.act', 'half_done', 'robot', 'luck',
                     uuidv7(), 'x')"
        ),
    )
    .await;
    let page = site.read(all(AuditAbout::Everything)).await;
    let [record] = page.as_slice() else {
        panic!("one entry: {page:?}");
    };
    let words = (
        record.action.as_str(),
        record.result.as_str(),
        record.actor_kind.as_str(),
    );
    assert_eq!(words, ("next.act", "half_done", "robot"));
}

#[tokio::test]
async fn an_entry_lives_and_dies_with_the_change_and_a_refusal_outlives_it() {
    let site = Site::start().await;
    let (tenant, person) = (site.tenant, Uuid::now_v7());
    let opened = entry(tenant, "cases.opened", person, Utc::now());
    let mut tx = site.store.db().tenant_write(tenant).await.unwrap();
    record_audit_entry(&mut tx, &opened).await.unwrap();
    tx.note_refusal(refusal(tenant));
    tx.rollback().await.unwrap();
    site.store.settle_refusals().await;
    let left = site.read(all(AuditAbout::Everything)).await;
    let [record] = left.as_slice() else {
        panic!("only the refusal: {left:?}");
    };
    assert_eq!(record.result, "refused");
    assert_eq!(record.permission.as_deref(), Some("cases.edit"));
    assert_eq!(record.reason.as_deref(), Some("not_granted"));

    // An entry of another organization cannot be written from inside this one.
    let mut tx = site.store.db().tenant_write(tenant).await.unwrap();
    let foreign = entry(Uuid::now_v7(), "cases.opened", person, Utc::now());
    let refused = record_audit_entry(&mut tx, &foreign).await;
    assert!(
        matches!(refused, Err(AuthError::TenantIsolationViolation)),
        "{refused:?}"
    );
}

/// The project and the module each hold the only connection of their pools. Whoever wrote a
/// refusal through one of them would wait for the very transaction that is waiting for it.
#[tokio::test]
async fn a_refusal_does_not_wait_for_a_second_connection() {
    let site = Site::start().await;
    let options = site.database.options(PROJECT_APP);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
        .await
        .unwrap();
    let target = Target::reader();
    let shared = AuthPools::shared_login(&pool.connect_options(), 1);
    let auth = AuthDb::connect(target.schema, target.rule, shared, target.catalog)
        .await
        .unwrap();
    let store = PgAuthStore::new(auth.clone());
    let tenant = site.tenant;

    let own = auth.tenant_write(tenant).await.unwrap();
    let mut project = pool.begin().await.unwrap();
    let started = Instant::now();
    let refused: AuthResult<()> = auth
        .in_tenant(&mut project, tenant, async |tx| {
            tx.note_refusal(refusal(tenant));
            Err(AuthError::AccessDenied("not granted".to_owned()))
        })
        .await;
    assert!(
        matches!(refused, Err(AuthError::AccessDenied(_))),
        "{refused:?}"
    );
    store.record_refusal(refusal(tenant));
    let waited = started.elapsed();
    assert!(waited < Duration::from_secs(1), "{waited:?}");

    // Both are there while the connections are still held, and after the project has given up.
    store.settle_refusals().await;
    assert_eq!(site.read(all(AuditAbout::Everything)).await.len(), 2);
    project.rollback().await.unwrap();
    own.rollback().await.unwrap();
    assert_eq!(site.read(all(AuditAbout::Everything)).await.len(), 2);
    assert_eq!(store.skipped_refusals(), 0);
}

#[tokio::test]
async fn too_many_refusals_are_counted_and_told_and_nobody_waits() {
    let log = log::LogCapture::default();
    let _listening = log::listen(&log);
    let site = Site::start().await;
    // The writer stands before a locked log.
    let mut holder = site.superuser.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE auth_reader.audit_log IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let started = Instant::now();
    for _ in 0..1_100 {
        site.store.record_refusal(refusal(site.tenant));
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    let skipped = site.store.skipped_refusals();
    assert!((99..=100).contains(&skipped), "{skipped}");
    holder.rollback().await.unwrap();
    let written = async || -> u64 {
        let written: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.audit_log")
            .fetch_one(&site.superuser)
            .await
            .unwrap();
        u64::try_from(written).unwrap()
    };
    // A busy machine needs longer for a full line than a server has for its end.
    let patience = Instant::now() + Duration::from_secs(60);
    while written().await < 1_100 - skipped && Instant::now() < patience {
        site.store.settle_refusals().await;
    }

    // The end of a server writes everything that is waiting.
    for _ in 0..50 {
        site.store.record_refusal(refusal(site.tenant));
    }
    site.store.close().await;
    let lost = site.store.skipped_refusals();
    assert_eq!(lost, skipped, "only what did not fit in the line");
    assert_eq!(written().await + lost, 1_150);
    let told: Vec<String> = log
        .lines()
        .into_iter()
        .filter(|line| line.contains("refusals are missing in the audit log"))
        .collect();
    assert!(!told.is_empty() && told[0].contains("skipped="), "{told:?}");
    let person_seen = told
        .iter()
        .any(|line| line.contains(&site.tenant.to_string()));
    assert!(!person_seen, "{told:?}");
}

#[tokio::test]
async fn one_caller_does_not_fill_the_log() {
    let site = Site::start().await;
    let one = refusal(site.tenant);
    for _ in 0..500 {
        let mut again = one.clone();
        again.id = Uuid::now_v7();
        site.store.record_refusal(again);
    }
    site.store.record_refusal(refusal(site.tenant));
    site.store.close().await;
    let AuditActor::Person { person } = one.actor else {
        unreachable!("a person was refused");
    };
    let entries: Vec<(Uuid, String, Option<i64>)> = sqlx::query_as(
        "SELECT actor_id, action, (details->>'count')::bigint FROM auth_reader.audit_log",
    )
    .fetch_all(&site.superuser)
    .await
    .unwrap();
    let of_one: Vec<_> = entries.iter().filter(|entry| entry.0 == person).collect();
    assert_eq!(of_one.len(), 21);
    let counted: Vec<_> = of_one
        .iter()
        .filter(|entry| entry.1 == "auth.refusals_counted")
        .collect();
    assert_eq!(counted.len(), 1);
    assert_eq!(counted[0].2, Some(480));
    assert_eq!(entries.len(), 22, "somebody else is written as usual");
    assert_eq!(site.store.skipped_refusals(), 0, "nothing is missing");
}

#[tokio::test]
async fn one_bad_refusal_does_not_take_the_others_along() {
    let site = Site::start().await;
    // The migration of a later release forbids a word that this one still writes.
    run(
        &site.superuser,
        "ALTER TABLE auth_reader.audit_log ADD CHECK (reason <> 'forbidden_word')",
    )
    .await;
    for number in 0..30 {
        let reason = if number == 7 {
            "forbidden_word"
        } else {
            "not_granted"
        };
        let one = refusal(site.tenant).because(word(reason));
        site.store.record_refusal(one);
    }
    site.store.record_refusal(refusal(Uuid::now_v7()));
    site.store.settle_refusals().await;
    assert_eq!(site.read(all(AuditAbout::Everything)).await.len(), 29);
    assert_eq!(site.store.skipped_refusals(), 1);
}

#[tokio::test]
async fn skipped_refusals_are_told_now_and_then_and_all_in_the_end() {
    let log = log::LogCapture::default();
    let _listening = log::listen(&log);
    let site = Site::start().await;
    run(
        &site.superuser,
        "ALTER TABLE auth_reader.audit_log ADD CHECK (reason <> 'forbidden_word')",
    )
    .await;
    let told = || {
        let lines = log.lines().into_iter();
        lines
            .filter(|line| line.contains("refusals are missing"))
            .map(|line| {
                let number = line.split("skipped=").nth(1).unwrap();
                number.split(' ').next().unwrap().parse::<u64>().unwrap()
            })
            .collect::<Vec<_>>()
    };
    for _ in 0..4 {
        let one = refusal(site.tenant).because(word("forbidden_word"));
        site.store.record_refusal(one);
        site.store.settle_refusals().await;
        // The writer tells before it takes the next one.
        site.store.settle_refusals().await;
    }
    assert_eq!(told(), [1], "the others wait for their time");
    site.store.close().await;
    assert_eq!(told(), [1, 3]);
}

#[tokio::test]
async fn what_the_end_of_a_server_does_not_write_is_told() {
    let log = log::LogCapture::default();
    let _listening = log::listen(&log);
    let site = Site::start().await;
    let mut holder = site.superuser.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE auth_reader.audit_log IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    for _ in 0..150 {
        site.store.record_refusal(refusal(site.tenant));
    }
    let started = Instant::now();
    site.store.close().await;
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "the end does not wait for ever"
    );
    assert_eq!(
        site.store.skipped_refusals(),
        150,
        "those being written count too"
    );
    let lines = log.lines().join("\n");
    assert!(
        lines.contains("refusals are missing in the audit log"),
        "{lines}"
    );
    holder.rollback().await.unwrap();
}

#[tokio::test]
async fn months_are_prepared_and_dropped_by_the_term_of_the_migrator() {
    let site = Site::start().await;
    let target = Target::reader();
    let ready = site.store.rotate_audit().await.unwrap();
    assert_eq!(
        (ready.created, ready.dropped, ready.waiting, ready.strays),
        (0, 0, 0, 0)
    );
    let mut tx = site.store.db().tenant_write(site.tenant).await.unwrap();
    let by_tenant = sqlx::query("SELECT audit_rotate()")
        .execute(tx.conn())
        .await;
    assert_eq!(code(by_tenant), "42501");
    drop(tx);

    // One month is missing and has an entry already; one is six years old, one is recent.
    run(
        &site.superuser,
        format!(
            "SET ROLE {MIGRATOR}; SET search_path = auth_reader; SET timezone = 'UTC';
             DO $$ DECLARE part text := 'audit_log_' || to_char(now() + interval '2 months', 'YYYY_MM');
             BEGIN EXECUTE format('DROP TABLE %I', part); END $$;
             CREATE TABLE audit_log_2020_01 PARTITION OF audit_log
                 FOR VALUES FROM ('2020-01-01') TO ('2020-02-01');"
        ),
    )
    .await;
    let person = Uuid::now_v7();
    let ahead: DateTime<Utc> =
        sqlx::query_scalar("SELECT date_trunc('month', now(), 'UTC') + interval '2 months 3 days'")
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    let old = "2020-01-15T00:00:00Z".parse().unwrap();
    for at in [ahead, old] {
        let entry = entry(site.tenant, "cases.opened", person, at);
        site.store.record(entry).await.unwrap();
    }
    let kept = site.store.rotate_audit().await.unwrap();
    assert_eq!(
        (kept.created, kept.dropped, kept.strays),
        (1, 0, 0),
        "kept for good by default"
    );
    assert_eq!(
        site.read(all(AuditAbout::Everything)).await.len(),
        2,
        "nothing was lost"
    );

    let migrator = site.database.options(MIGRATOR);
    let keep = |months| keep_audit_months(&migrator, &target.schema, months);
    assert!(matches!(
        keep(Some(0)).await,
        Err(AuthError::InvalidConfig(_))
    ));
    keep(Some(36)).await.unwrap();
    // A long reader holds the log: the month waits, everything else goes on.
    let mut reader = site.superuser.begin().await.unwrap();
    sqlx::raw_sql("SELECT count(*) FROM auth_reader.audit_log")
        .execute(&mut *reader)
        .await
        .unwrap();
    let busy = site.store.rotate_audit().await.unwrap();
    assert_eq!((busy.dropped, busy.waiting), (0, 1));
    reader.rollback().await.unwrap();
    let dropped = site.store.rotate_audit().await.unwrap();
    assert_eq!((dropped.dropped, dropped.waiting), (1, 0));
    let left = site.read(all(AuditAbout::Everything)).await;
    assert_eq!(
        left.iter().map(|record| record.at).collect::<Vec<_>>(),
        [ahead]
    );

    // The new month is as closed as the others, and the server starts with it.
    site.database.connect(&target).await.unwrap();
    let working = site.database.options(READER_APP);
    let by_the_server = keep_audit_months(&working, &target.schema, Some(1)).await;
    assert!(
        by_the_server.is_err(),
        "a working login cannot shorten the term"
    );
}

/// A reader of an old month holds the whole log. Every month past the term would wait for it in turn,
/// longer than a query may take, and the coming month would be undone along with them.
#[tokio::test]
async fn old_months_in_use_do_not_stop_the_coming_ones() {
    let site = Site::start().await;
    let mut months = String::new();
    for month in 1..=6 {
        let next = month + 1;
        months.push_str(&format!(
            "CREATE TABLE audit_log_2020_0{month} PARTITION OF audit_log
                 FOR VALUES FROM ('2020-0{month}-01') TO ('2020-0{next}-01');"
        ));
    }
    run(
        &site.superuser,
        format!(
            "SET ROLE {MIGRATOR}; SET search_path = auth_reader; SET timezone = 'UTC';
             DO $$ DECLARE part text := 'audit_log_' || to_char(now() + interval '2 months', 'YYYY_MM');
             BEGIN EXECUTE format('DROP TABLE %I', part); END $$;
             UPDATE audit_policy SET keep_months = 36;
             {months}"
        ),
    )
    .await;
    // Without a lower bound the reader holds the spare partition too, and then the coming month
    // itself has to wait for the next call.
    let mut reader = site.superuser.begin().await.unwrap();
    sqlx::raw_sql("SELECT count(*) FROM auth_reader.audit_log WHERE at < '2020-02-01Z'")
        .execute(&mut *reader)
        .await
        .unwrap();
    let held = site.store.rotate_audit().await;
    assert!(matches!(held, Err(AuthError::Busy)), "{held:?}");
    reader.rollback().await.unwrap();
    let mut reader = site.superuser.begin().await.unwrap();
    sqlx::raw_sql(
        "SELECT count(*) FROM auth_reader.audit_log
         WHERE at >= '2020-01-01Z' AND at < '2020-02-01Z'",
    )
    .execute(&mut *reader)
    .await
    .unwrap();
    let busy = site.store.rotate_audit().await.unwrap();
    assert_eq!((busy.created, busy.dropped, busy.waiting), (1, 0, 6));
    reader.rollback().await.unwrap();
    let free = site.store.rotate_audit().await.unwrap();
    assert_eq!((free.created, free.dropped, free.waiting), (0, 6, 0));
}

#[tokio::test]
async fn temporary_tables_of_the_caller_do_not_mislead_the_rotation() {
    let site = Site::start().await;
    let mut tx = site.store.db().identity_write().await.unwrap();
    sqlx::raw_sql(
        "CREATE TEMP TABLE audit_log (at timestamptz);
         CREATE TEMP TABLE audit_log_rest (at timestamptz);
         CREATE TEMP TABLE audit_policy (only_row boolean, keep_months bigint);
         INSERT INTO pg_temp.audit_policy VALUES (true, 1);
         INSERT INTO pg_temp.audit_log_rest VALUES (now());
         GRANT ALL ON pg_temp.audit_log, pg_temp.audit_log_rest, pg_temp.audit_policy TO PUBLIC;",
    )
    .execute(tx.conn())
    .await
    .unwrap();
    let seen: (i64, i64, i64) =
        sqlx::query_as("SELECT created, dropped, strays FROM audit_rotate()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
    assert_eq!(seen, (0, 0, 0));
}

/// Every question goes along an index in every month, with real values and with a general plan.
#[tokio::test]
async fn no_question_reads_a_whole_month() {
    let site = Site::start().await;
    let tenant = site.tenant;
    run(
        &site.superuser,
        format!(
            "SET search_path = auth_reader; SET timezone = 'UTC';
             DO $$ DECLARE m timestamptz; BEGIN FOR i IN 1..3 LOOP
                 m := date_trunc('month', now()) - make_interval(months => i);
                 EXECUTE format('CREATE TABLE %I PARTITION OF audit_log FOR VALUES FROM (%L) TO (%L)',
                     'audit_log_' || to_char(m, 'YYYY_MM'), m, m + interval '1 month');
             END LOOP; END $$;
             INSERT INTO audit_log (id, tenant_id, at, action, result, actor_kind, actor_id,
                 on_behalf_of, delegation_id, place_id, subject_kind, subject_id, target_id)
             SELECT gen_random_uuid(),
                 CASE WHEN seq % 2 = 0 THEN '{tenant}'::uuid ELSE gen_random_uuid() END,
                 date_trunc('month', now()) - make_interval(months => m_idx)
                     + make_interval(secs => (g - 1) * 160),
                 CASE WHEN seq % 20 = 0 THEN 'auth.login_failed' ELSE 'cases.opened' END,
                 'done', 'agent',
                 number(seq % 200), number(seq % 201), gen_random_uuid(),
                 CASE WHEN seq % 10 = 0 THEN NULL ELSE number(seq % 100) END,
                 'case', (seq % 5000)::text, number(seq % 3000)
             FROM generate_series(0, 3) AS m_idx
             CROSS JOIN generate_series(1, 15000) AS g
             CROSS JOIN LATERAL (SELECT m_idx * 15000 + g AS seq) AS s;
             ANALYZE audit_log;"
        )
        .replace("number(seq % 200)", "lpad(to_hex(seq % 200), 32, '0')::uuid")
        .replace("number(seq % 201)", "lpad(to_hex(seq % 201), 32, '0')::uuid")
        .replace("number(seq % 100)", "lpad(to_hex(seq % 100), 32, '0')::uuid")
        .replace("number(seq % 3000)", "lpad(to_hex(seq % 3000), 32, '0')::uuid"),
    )
    .await;
    let number = |n: u128| Uuid::from_u128(n);
    let page = site.read(all(AuditAbout::Everything)).await;
    let cursor = page.last().map(AuditRecord::cursor);
    let month_start: DateTime<Utc> = sqlx::query_scalar(
        "SELECT date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
    )
    .fetch_one(&site.superuser)
    .await
    .unwrap();
    let window = (
        Some(month_start - TimeDelta::days(45)),
        Some(month_start + TimeDelta::days(15)),
    );
    let login_failed = Some(ActionCode::parse("auth.login_failed").unwrap());
    for about in [
        AuditAbout::Everything,
        AuditAbout::Subject(case("78")),
        AuditAbout::DoneBy(number(78)),
        AuditAbout::DoneFor(number(78)),
        AuditAbout::DoneTo(number(78)),
    ] {
        for (places, include_placeless) in [
            (None, false),
            (Some(vec![number(78), number(12)]), false),
            (Some(vec![number(78), number(12)]), true),
        ] {
            for action in [None, login_failed.clone()] {
                for (since, until) in [(None, None), window] {
                    for before in [None, cursor] {
                        for plan in ["force_custom_plan", "force_generic_plan"] {
                            let query = AuditQuery {
                                about: about.clone(),
                                places: places.clone(),
                                include_placeless,
                                action: action.clone(),
                                since,
                                until,
                                before,
                                limit: 50,
                            };
                            let name = format!("{query:?} {plan}");
                            let explained = site.store.explain_audit(tenant, &query, plan).await;
                            // Months without a single entry are one empty page, and reading it is right.
                            let rows = scanned(&explained);
                            assert!(rows < 1.0, "{name}: {rows} rows by a full scan");
                        }
                    }
                }
            }
        }
    }
}

/// Rows read by all full scans of a plan.
fn scanned(plan: &serde_json::Value) -> f64 {
    let own = if plan["Node Type"] == "Seq Scan" {
        let rows = plan["Actual Rows"].as_f64().unwrap_or(0.0);
        let removed = plan["Rows Removed by Filter"].as_f64().unwrap_or(0.0);
        (rows + removed) * plan["Actual Loops"].as_f64().unwrap_or(1.0)
    } else {
        0.0
    };
    let below = match plan {
        serde_json::Value::Array(all) => all.iter().map(scanned).sum(),
        serde_json::Value::Object(fields) => fields.values().map(scanned).sum::<f64>(),
        _ => 0.0,
    };
    own + below
}

impl PgAuthStore {
    async fn explain_audit(
        &self,
        tenant: Uuid,
        query: &AuditQuery,
        plan: &str,
    ) -> serde_json::Value {
        let mut tx = self.db().tenant_read(tenant).await.unwrap();
        let mode = format!("SET LOCAL plan_cache_mode = {plan}");
        sqlx::raw_sql(AssertSqlSafe(mode))
            .execute(tx.conn())
            .await
            .unwrap();
        let sql = format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            crate::store::page_sql(query)
        );
        let explained = crate::store::bind_page(sqlx::query(AssertSqlSafe(sql)), tenant, query);
        let row = explained.fetch_one(tx.conn()).await.unwrap();
        sqlx::Row::get(&row, 0)
    }
}
