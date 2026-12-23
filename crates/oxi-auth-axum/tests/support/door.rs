//! Helper for talking to a real `OperatorDoor` Unix socket in HTTP integration tests.

use std::fs::Permissions;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration as StdDuration, Instant};

use axum::Router;
use axum::http::{Method, StatusCode};
use oxi_auth_axum::OperatorDoor;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::ports::AccessKeyStore;
use serde_json::Value;
use tokio::sync::oneshot;
use uuid::Uuid;

use super::TestEnv;

/// Parameters for [`OpenDoor::slow_body_race`].
pub struct SlowDoorRequest<'a> {
    pub method: Method,
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub key_id: Uuid,
    pub body: Value,
}

/// Real `OperatorDoor` Unix socket mounted on a temporary 0o750 folder for one test.
pub struct OpenDoor {
    dir: PathBuf,
    socket: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl OpenDoor {
    pub async fn start(env: &TestEnv, app: Router) -> Self {
        let dir =
            std::env::temp_dir().join(format!("operator-door-test-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
        let socket = dir.join("operator.sock");
        let (stop, stopped) = oneshot::channel::<()>();
        let door = OperatorDoor::new(&socket, &env.state);
        let task = tokio::spawn(async move {
            door.serve(app, async {
                let _ = stopped.await;
            })
            .await;
        });
        let started = Instant::now();
        while !socket.exists() {
            assert!(
                started.elapsed() < StdDuration::from_secs(10),
                "operator door did not open"
            );
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
        Self {
            dir,
            socket,
            stop: Some(stop),
            task: Some(task),
        }
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let socket = self.socket.clone();
        let method = method.as_str().to_owned();
        let path = path.to_owned();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let payload = body.map(|value| value.to_string()).unwrap_or_default();
        tokio::task::spawn_blocking(move || unix_http(&socket, &method, &path, &headers, &payload))
            .await
            .unwrap()
    }

    /// Send HTTP/1.1 headers with `Content-Length` over the real Unix socket, wait until
    /// `KeyCaller` records `last_used_at` for `req.key_id` in PostgreSQL, run `interrupt` (e.g.
    /// `operator-key revoke`), then send the JSON body bytes and return `(status, body)`.
    pub async fn slow_body_race(
        &self,
        env: &TestEnv,
        req: SlowDoorRequest<'_>,
        interrupt: impl std::future::Future<Output = ()>,
    ) -> (StatusCode, Value) {
        let socket = self.socket.clone();
        let method = req.method.as_str().to_owned();
        let path = req.path.to_owned();
        let headers: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let key_id = req.key_id;
        let payload = req.body.to_string();
        let payload_len = payload.len();

        let mut stream = tokio::task::spawn_blocking(move || {
            let mut stream = StdUnixStream::connect(&socket).unwrap();
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: door\r\nConnection: close\r\n\
                 Content-Type: application/json\r\nContent-Length: {payload_len}\r\n"
            )
            .unwrap();
            for (name, value) in &headers {
                write!(stream, "{name}: {value}\r\n").unwrap();
            }
            write!(stream, "\r\n").unwrap();
            stream.flush().unwrap();
            stream
        })
        .await
        .unwrap();

        let started = Instant::now();
        loop {
            let keys = env.pg.keys_of(Holder::Operator).await.unwrap();
            if keys
                .iter()
                .any(|k| k.id == key_id && k.last_used_at.is_some())
            {
                break;
            }
            assert!(
                started.elapsed() < StdDuration::from_secs(10),
                "KeyCaller did not record Operator key use before body"
            );
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }

        interrupt.await;

        tokio::task::spawn_blocking(move || {
            stream.write_all(payload.as_bytes()).unwrap();
            stream.flush().unwrap();
            read_http_response(&mut stream)
        })
        .await
        .unwrap()
    }

    pub async fn close(mut self) {
        self.stop.take();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for OpenDoor {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Minimal HTTP/1.0 client over a real Unix socket so tests exercise `OperatorDoor` directly
/// without adding extra dev-dependencies.
fn unix_http(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    payload: &str,
) -> (StatusCode, Value) {
    let mut stream = StdUnixStream::connect(socket).unwrap();
    write!(stream, "{method} {path} HTTP/1.0\r\n").unwrap();
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        write!(stream, "Host: door\r\n").unwrap();
    }
    if !payload.is_empty() {
        write!(
            stream,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        )
        .unwrap();
    }
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").unwrap();
    }
    write!(stream, "\r\n").unwrap();
    if !payload.is_empty() {
        stream.write_all(payload.as_bytes()).unwrap();
    }
    stream.flush().unwrap();
    read_http_response(&mut stream)
}

fn read_http_response(stream: &mut StdUnixStream) -> (StatusCode, Value) {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
    (StatusCode::from_u16(code).unwrap(), body)
}
