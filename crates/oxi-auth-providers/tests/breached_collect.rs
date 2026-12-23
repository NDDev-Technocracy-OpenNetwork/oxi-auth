//! Collecting the public list from a local copy of its HTTP edge.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use oxi_auth_providers::breached::{CollectOptions, collect};
use sha1::{Digest, Sha1};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// Two batches of parts and a bit.
const PARTS: u32 = 600;

/// Answers any part with invented suffixes: two rare ones and two frequent ones.
struct Ranges {
    requests: Arc<AtomicUsize>,
    /// From this request on the service is broken; `u32::MAX` never.
    broken_from: Arc<AtomicU32>,
    broken: ResponseTemplate,
}

impl Respond for Ranges {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let number = self.requests.fetch_add(1, Ordering::SeqCst);
        if number >= self.broken_from.load(Ordering::SeqCst) as usize {
            return self.broken.clone();
        }
        let part = request.url.path().rsplit('/').next().unwrap();
        assert_eq!(part.len(), 5);
        let body: String = [3, 99, 100, 5_000]
            .iter()
            .map(|count| {
                let digest = hex::encode_upper(Sha1::digest(format!("{part}:{count}")));
                format!("{}:{count}\r\n", &digest[..35])
            })
            .collect();
        ResponseTemplate::new(200).set_body_string(body)
    }
}

struct Service {
    port: u16,
    backend_port: Arc<AtomicU16>,
    _servers: Vec<MockServer>,
    requests: Arc<AtomicUsize>,
    broken_from: Arc<AtomicU32>,
    dir: PathBuf,
}

impl Service {
    async fn start(broken_from: u32, broken: ResponseTemplate) -> Self {
        let (server, requests, broken_from) = Self::spawn_backend(broken_from, broken).await;
        let backend_port = Arc::new(AtomicU16::new(server.address().port()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Arc::clone(&backend_port);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let upstream_port = target.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", upstream_port)).await
                    {
                        let _ = copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("collect-{}", Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).unwrap();
        Self {
            port,
            backend_port,
            _servers: vec![server],
            requests,
            broken_from,
            dir,
        }
    }

    async fn spawn_backend(
        broken_from: u32,
        broken: ResponseTemplate,
    ) -> (MockServer, Arc<AtomicUsize>, Arc<AtomicU32>) {
        let server = MockServer::start().await;
        let requests = Arc::new(AtomicUsize::new(0));
        let broken_from = Arc::new(AtomicU32::new(broken_from));
        Mock::given(method("GET"))
            .respond_with(Ranges {
                requests: Arc::clone(&requests),
                broken_from: Arc::clone(&broken_from),
                broken,
            })
            .mount(&server)
            .await;
        (server, requests, broken_from)
    }

    /// Switch new connections to a fresh mock backend with an isolated request counter while
    /// keeping the same `range_url` so `collection.json` matches across resumed runs.
    async fn reset_backend(&mut self, broken_from: u32, broken: ResponseTemplate) {
        let (server, requests, broken_from) = Self::spawn_backend(broken_from, broken).await;
        self.backend_port
            .store(server.address().port(), Ordering::SeqCst);
        self._servers.push(server);
        self.requests = requests;
        self.broken_from = broken_from;
    }

    fn options(&self, name: &str) -> CollectOptions {
        CollectOptions {
            range_url: format!("http://127.0.0.1:{}/range", self.port),
            work_dir: self.dir.join(name),
            out: self.dir.join(format!("{name}.bin")),
            threshold: 100,
            requests_per_second: 200,
            ranges: PARTS,
            retry_pause: Duration::from_millis(1),
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn start_of_collection() -> DateTime<Utc> {
    "2026-12-22T00:00:00Z".parse().unwrap()
}

#[tokio::test]
async fn interrupted_collection_continues_and_gives_the_same_file() {
    let mut service = Service::start(u32::MAX, ResponseTemplate::new(404)).await;
    let now = start_of_collection();

    let whole = service.options("whole");
    let began = Instant::now();
    let mut last = None;
    let digest = collect(&whole, now, |progress| last = Some(progress))
        .await
        .unwrap();
    let last = last.unwrap();
    assert_eq!((last.ranges_done, last.ranges_total), (PARTS, PARTS));
    // Two of the four entries of every part reach the threshold.
    assert_eq!(last.entries, u64::from(PARTS) * 2);
    assert_eq!(service.requests.load(Ordering::SeqCst), PARTS as usize);
    // 600 requests at 200 per second: the first goes at once, the last not before 599 intervals.
    assert!(began.elapsed() >= Duration::from_millis(599 * 5));

    // Breaks in the second batch, continues the next day, does not repeat the first batch.
    let resumed = service.options("resumed");
    service.reset_backend(400, ResponseTemplate::new(404)).await;
    let err = collect(&resumed, now, |_| {}).await.unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");
    assert!(!resumed.out.exists());
    service
        .reset_backend(u32::MAX, ResponseTemplate::new(404))
        .await;
    let resumed_digest = collect(&resumed, now + chrono::Duration::days(1), |_| {})
        .await
        .unwrap();
    assert_eq!(
        service.requests.load(Ordering::SeqCst),
        PARTS as usize - 256
    );
    assert_eq!(resumed_digest, digest);
    assert_eq!(
        fs::read(&resumed.out).unwrap(),
        fs::read(&whole.out).unwrap()
    );

    // A damaged saved batch is fetched again instead of being trusted.
    let batch = resumed.work_dir.join("00000.keys");
    let mut raw = fs::read(&batch).unwrap();
    raw[40] ^= 1;
    fs::write(&batch, raw).unwrap();
    service
        .reset_backend(u32::MAX, ResponseTemplate::new(404))
        .await;
    assert_eq!(collect(&resumed, now, |_| {}).await.unwrap(), digest);
    assert_eq!(service.requests.load(Ordering::SeqCst), 256);

    // Parts collected with another threshold must not get into the same file.
    let mixed = CollectOptions {
        threshold: 10,
        ..resumed
    };
    let err = collect(&mixed, now, |_| {}).await.unwrap_err();
    assert!(err.to_string().contains("other options"), "{err}");
}

#[tokio::test]
async fn a_busy_service_is_given_time_and_then_the_collection_stops() {
    let busy = ResponseTemplate::new(429).insert_header("retry-after", "1");
    let service = Service::start(3, busy.clone()).await;
    let mut options = service.options("busy");
    options.ranges = 5;
    let healing = Arc::clone(&service.broken_from);
    let heal = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        healing.store(u32::MAX, Ordering::SeqCst);
    });
    let began = Instant::now();
    collect(&options, start_of_collection(), |_| {})
        .await
        .unwrap();
    heal.await.unwrap();
    assert!(
        began.elapsed() >= Duration::from_secs(1),
        "retry-after was ignored"
    );

    let down = Service::start(0, ResponseTemplate::new(503)).await;
    let mut options = down.options("down");
    options.ranges = 1;
    let err = collect(&options, start_of_collection(), |_| {})
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("run the same command later"),
        "{err}"
    );
    assert_eq!(down.requests.load(Ordering::SeqCst), 8);
}

#[tokio::test]
async fn an_answer_that_is_not_understood_stops_the_collection() {
    for body in ["", "<html>blocked</html>", "0123:5\r\n"] {
        let service = Service::start(0, ResponseTemplate::new(200).set_body_string(body)).await;
        let mut options = service.options("odd");
        options.ranges = 1;
        assert!(
            collect(&options, start_of_collection(), |_| {})
                .await
                .is_err(),
            "{body}"
        );
        assert!(!options.out.exists());
    }
}
