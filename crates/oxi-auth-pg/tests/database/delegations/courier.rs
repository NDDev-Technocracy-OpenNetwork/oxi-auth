//! Events on their way to the project.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::ports::{EventSink, EventsNotNeeded, NotTaken, OutboxStore, OutgoingEvent};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};
use uuid::Uuid;

use super::commands::Request;
use super::site::{Ground, Site};
use crate::PgAuthStore;
use crate::courier::Pace;
use crate::database_tests::audit::log;

const QUICK: Pace = Pace {
    poll: Duration::from_millis(20),
    term: Duration::from_millis(3_000),
    patience: Duration::from_millis(400),
    first_pause: Duration::from_millis(40),
    longest_pause: Duration::from_millis(160),
};

#[derive(Default)]
struct Project {
    /// Ids in the order they came, repeats included.
    taken: Mutex<Vec<Uuid>>,
    refuses: AtomicBool,
    silent: AtomicBool,
    asked: AtomicU64,
}

impl EventSink for Project {
    async fn take(&self, event: &OutgoingEvent) -> Result<(), NotTaken> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.silent.load(Ordering::SeqCst) {
            sleep(Duration::from_secs(3_600)).await;
        }
        if self.refuses.load(Ordering::SeqCst) {
            return Err(NotTaken("not_ready"));
        }
        self.taken.lock().unwrap().push(event.id);
        Ok(())
    }
}

impl Project {
    fn taken(&self) -> Vec<Uuid> {
        self.taken.lock().unwrap().clone()
    }

    async fn wait_for(&self, count: usize) {
        until("the events", || self.taken().len() >= count).await;
    }
}

async fn until(what: &str, ready: impl Fn() -> bool) {
    let patience = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < patience, "waited too long for {what}");
        sleep(Duration::from_millis(5)).await;
    }
}

struct Copy {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Copy {
    fn start(store: &PgAuthStore, project: &Arc<Project>) -> Self {
        Self::start_at(QUICK, store, project)
    }

    fn start_at(pace: Pace, store: &PgAuthStore, project: &Arc<Project>) -> Self {
        let (stop, stopped) = oneshot::channel();
        let (store, project) = (store.clone(), Arc::clone(project));
        let task = tokio::spawn(async move {
            let stopped = async { drop(stopped.await) };
            store.deliver_at(pace, &*project, stopped).await;
        });
        Self { stop, task }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

/// New delegations of one subject. Each writes one event, and one more about the end of the one
/// before it.
async fn issue(site: &Site<'_>, ids: std::ops::Range<u32>) {
    for id in ids {
        let request = Request {
            id,
            subject: 0,
            person: 31,
            agent: 41,
            codes: vec!["work.do"],
            until: 5,
            fresh: false,
        };
        site.issue(&request).await.unwrap();
    }
}

async fn waiting(ground: &Ground) -> Vec<Uuid> {
    let events = ground.store.waiting_events(1_000).await.unwrap();
    events.iter().map(|event| event.id).collect()
}

#[tokio::test]
async fn events_come_once_and_in_their_order() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    // More than one page.
    issue(&site, 1_000..1_060).await;
    let written = waiting(&ground).await;
    assert_eq!(written.len(), 119);
    let project = Arc::new(Project::default());
    let copy = Copy::start(&ground.store, &project);
    project.wait_for(119).await;
    issue(&site, 1_060..1_061).await;
    project.wait_for(121).await;
    copy.stop().await;
    let taken = project.taken();
    assert_eq!(taken[..119], written);
    assert_eq!(taken.len(), 121);
    assert_eq!(ground.store.backlog().await.unwrap().waiting, 0);
}

#[tokio::test]
async fn an_event_that_is_not_taken_holds_the_others_aloud() {
    let journal = log::LogCapture::default();
    let _listening = log::listen(&journal);
    let ground = Ground::start().await;
    let site = ground.site().await;
    issue(&site, 1_000..1_002).await;
    let written = waiting(&ground).await;
    let project = Arc::new(Project::default());
    project.refuses.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let copy = Copy::start(&ground.store, &project);
    let asked = |count| {
        let project = &project;
        move || project.asked.load(Ordering::SeqCst) >= count
    };
    until("five tries", asked(5)).await;
    // 40, 80, 160 and 160 ms lie between them.
    assert!(started.elapsed() >= Duration::from_millis(440));
    assert!(project.taken().is_empty());
    let told: Vec<String> = journal
        .lines()
        .into_iter()
        .filter(|line| line.contains("has not taken an event"))
        .collect();
    assert!(told.len() >= 4, "{told:?}");
    assert!(
        told[1].contains("2 times in a row (not_ready); 3 events wait"),
        "{told:?}"
    );
    assert!(!told[1].contains(&site.id(1_000).to_string()), "{told:?}");

    project.refuses.store(false, Ordering::SeqCst);
    project.wait_for(3).await;
    copy.stop().await;
    assert_eq!(project.taken(), written);
}

#[tokio::test]
async fn a_project_that_does_not_answer_is_asked_again() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    issue(&site, 1_000..1_001).await;
    let project = Arc::new(Project::default());
    project.silent.store(true, Ordering::SeqCst);
    let copy = Copy::start(&ground.store, &project);
    until("a second try", || project.asked.load(Ordering::SeqCst) >= 2).await;
    project.silent.store(false, Ordering::SeqCst);
    project.wait_for(1).await;
    copy.stop().await;

    // A stop does not wait for the project either.
    let slow = Pace {
        patience: Duration::from_secs(3_600),
        ..QUICK
    };
    project.silent.store(true, Ordering::SeqCst);
    let asked = project.asked.load(Ordering::SeqCst);
    issue(&site, 1_001..1_002).await;
    let copy = Copy::start_at(slow, &ground.store, &project);
    until("a try", || project.asked.load(Ordering::SeqCst) > asked).await;
    let stopped = tokio::time::timeout(Duration::from_secs(20), copy.stop()).await;
    assert!(stopped.is_ok(), "the server waits for the project");
    assert_eq!(ground.store.backlog().await.unwrap().waiting, 2);
}

async fn all_noted(ground: &Ground) {
    let patience = Instant::now() + Duration::from_secs(20);
    while ground.store.backlog().await.unwrap().waiting > 0 {
        assert!(Instant::now() < patience, "taken events are not noted");
        sleep(Duration::from_millis(5)).await;
    }
}

/// Who delivers and until when.
async fn holder(ground: &Ground) -> Option<(Uuid, DateTime<Utc>)> {
    sqlx::query_as("SELECT holder, held_until FROM auth_reader.event_courier")
        .fetch_optional(&ground.superuser)
        .await
        .unwrap()
}

#[tokio::test]
async fn one_copy_works_and_another_takes_over() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    let (first, second) = (Arc::new(Project::default()), Arc::new(Project::default()));
    let one = Copy::start(&ground.store, &first);
    issue(&site, 1_000..1_001).await;
    first.wait_for(1).await;
    let two = Copy::start(&ground.store, &second);
    // Longer than a term: the first one renews it.
    sleep(QUICK.term * 2).await;
    issue(&site, 1_001..1_003).await;
    first.wait_for(5).await;
    assert!(second.taken().is_empty(), "two copies work at once");

    // It stops as it should, and the other one starts at once.
    let before = holder(&ground).await.unwrap();
    one.stop().await;
    let after = holder(&ground).await;
    assert!(
        after.is_none_or(|(copy, _)| copy != before.0),
        "the term is not given back"
    );
    issue(&site, 1_003..1_004).await;
    second.wait_for(2).await;

    // It dies, and the next one waits for the end of its term. Killed between the answer of the
    // project and the note about it, it would leave the event to come again.
    all_noted(&ground).await;
    two.task.abort();
    assert!(two.task.await.unwrap_err().is_cancelled());
    let (_, term_ends) = holder(&ground).await.unwrap();
    let third = Arc::new(Project::default());
    let three = Copy::start(&ground.store, &third);
    issue(&site, 1_004..1_005).await;
    let written = waiting(&ground).await;
    third.wait_for(2).await;
    three.stop().await;
    assert_eq!(third.taken(), written);
    let first_of_third: DateTime<Utc> =
        sqlx::query_scalar("SELECT delivered_at FROM auth_reader.event_outbox WHERE id = $1")
            .bind(written[0])
            .fetch_one(&ground.superuser)
            .await
            .unwrap();
    assert!(first_of_third >= term_ends, "the term was not over yet");
}

#[tokio::test]
async fn events_nobody_needs_do_not_pile_up() {
    let ground = Ground::start().await;
    let site = ground.site().await;
    issue(&site, 1_000..1_003).await;
    crate::database_tests::support::run(
        &ground.superuser,
        "UPDATE auth_reader.event_outbox SET delivered_at = now() - interval '8 days'
         WHERE position = (SELECT min(position) FROM auth_reader.event_outbox)",
    )
    .await;
    let stop = sleep(Duration::from_millis(600));
    ground.store.deliver_at(QUICK, &EventsNotNeeded, stop).await;
    let kept: (i64, i64) =
        sqlx::query_as("SELECT count(*), count(delivered_at) FROM auth_reader.event_outbox")
            .fetch_one(&ground.superuser)
            .await
            .unwrap();
    assert_eq!(kept, (4, 4), "one is a week old and gone");
}
