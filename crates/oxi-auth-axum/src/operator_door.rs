//! The local operator door: where Operator comes in.
//!
//! It is a Unix socket, not an address: the network cannot reach it. The operator comes over SSH and
//! forwards the socket to itself, `ssh -L 127.0.0.1:8471:/run/project/operator.sock server`. So a
//! leaked key of Operator opens nothing without a login on the server.
//!
//! The socket lies in a folder that only the application and one group enter. In a container it is a
//! folder of the server mounted into it. Two releases side by side need two names, or the newer one
//! refuses to bind the live socket and the older one keeps serving it.

use std::future::Future;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::{Extension, Router};
use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::access_key::{DoorState, Holder};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::{AccessKeyStore, DynAccessKeyStore};
use oxi_auth_core::secret::random_base64url;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::extractors::CameThroughTheDoor;
use crate::state::AuthRouterState;

/// How soon the first key opens the door and the end of the last one shuts it. A revoked key is
/// refused at once in any case.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// How long requests that are being answered may take when the door shuts.
const LAST_REQUESTS: Duration = Duration::from_secs(10);
/// How often it is said that the last key ends soon.
const ONE_DAY: TimeDelta = TimeDelta::days(1);
/// Portable Unix `sockaddr_un.sun_path` limit (104 bytes on BSD/macOS minus trailing NUL).
const MAX_SUN_PATH_BYTES: usize = 103;
/// Permissions for the published operator socket: owner and operator group only.
const SOCKET_MODE: u32 = 0o660;
/// Sibling lock file serializing socket cleanup, publication, and shutdown across processes.
const LOCK_FILE_NAME: &str = ".cd.lock";
/// Permissions for the sibling lock file: owner read/write only.
const LOCK_FILE_MODE: u32 = 0o600;

/// Opens while some key of Operator works, and stays shut otherwise.
pub struct OperatorDoor {
    socket: PathBuf,
    keys: Arc<DynAccessKeyStore<'static>>,
    clock: Arc<dyn Clock>,
}

impl OperatorDoor {
    pub fn new(socket: impl Into<PathBuf>, state: &AuthRouterState) -> Self {
        Self {
            socket: socket.into(),
            keys: Arc::clone(&state.access_keys),
            clock: Arc::clone(&state.clock),
        }
    }

    /// Serves `app` at the door until `shutdown`. `app` is the same router that serves the network,
    /// with the routes of the project. Spawn it next to the ordinary listener.
    ///
    /// A door that cannot open is an event in the journal and does not stop the application.
    pub async fn serve(self, app: Router, shutdown: impl Future<Output = ()> + Send) {
        let app = app.layer(Extension(CameThroughTheDoor));
        let mut shutdown = pin!(shutdown);
        let mut ticks = interval(CHECK_EVERY);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut open: Option<Opened> = None;
        let mut has_failed = false;
        let mut was_open = false;
        let mut shut_as: Option<DoorState> = None;
        let mut warned_at: Option<DateTime<Utc>> = None;
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                _ = ticks.tick() => {}
            }
            // Without an answer the door stays as it is: nobody comes in without the row of the key.
            let Ok(keys) = self.keys.keys_of(Holder::Operator).await else {
                continue;
            };
            let now = self.clock.now();
            let door = DoorState::of(&keys, now);
            if door.is_open() {
                shut_as = None;
            } else {
                if let Some(opened) = open.take() {
                    opened.shut().await;
                }
                if shut_as != Some(door) {
                    // A server that starts without a key has nothing to tell.
                    if was_open || door == DoorState::ShutByTerm {
                        tell_shut(door);
                    }
                    shut_as = Some(door);
                }
                was_open = false;
                continue;
            }
            was_open = true;
            if let Some(days) = door.ends_soon(now)
                && warned_at.is_none_or(|at| now - at >= ONE_DAY)
            {
                warned_at = Some(now);
                tracing::warn!(
                    name: "operator_key_ends_soon",
                    target: "oxi_auth.lifecycle",
                    error_category = "config",
                    "the last key of Operator ends in {days} days, then the local operator door shuts"
                );
            }
            if open.is_some() {
                continue;
            }
            match Opened::new(&self.socket, app.clone()).await {
                Ok(opened) => {
                    open = Some(opened);
                    has_failed = false;
                    tracing::info!(
                        name: "operator_door_open",
                        target: "oxi_auth.lifecycle",
                        "the local operator door is open"
                    );
                }
                Err(problem) if !has_failed => {
                    has_failed = true;
                    tracing::error!(
                        name: "operator_door_failed",
                        target: "oxi_auth.lifecycle",
                        error_category = "config",
                        "the local operator door does not open: {problem}"
                    );
                }
                Err(_) => {}
            }
        }
        if let Some(opened) = open {
            opened.shut().await;
        }
    }
}

/// An end nobody wanted is an event of its own, so an alert can tell the two apart.
fn tell_shut(door: DoorState) {
    if door == DoorState::ShutByTerm {
        tracing::error!(
            name: "operator_door_shut_by_term",
            target: "oxi_auth.lifecycle",
            error_category = "config",
            "the term of the last key of Operator is over, the local operator door is shut"
        );
    } else {
        tracing::info!(
            name: "operator_door_shut",
            target: "oxi_auth.lifecycle",
            "no key of Operator works, the local operator door is shut"
        );
    }
}

struct Opened {
    socket: PathBuf,
    identity: (u64, u64),
    stop: Option<oneshot::Sender<()>>,
    server: JoinHandle<()>,
}

impl Opened {
    async fn new(socket: &Path, app: Router) -> Result<Self, String> {
        let folder = socket
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("the socket has no folder")?;
        let folder_owned = folder.to_owned();
        let socket_owned = socket.to_owned();
        let (std_listener, identity) = tokio::task::spawn_blocking(move || {
            // Check folder permissions before creating `.cd.lock`, then re-check inside the lock.
            verify_folder_permissions(&folder_owned)?;
            let _lock = lock_folder(&folder_owned, &socket_owned)?;
            verify_folder_permissions(&folder_owned)?;
            clear_locked(&socket_owned)?;
            bind_with_mode(&folder_owned, &socket_owned)
        })
        .await
        .map_err(|err| format!("operator door startup task failed: {err}"))??;

        let listener = match UnixListener::from_std(std_listener) {
            Ok(listener) => listener,
            Err(err) => {
                let cleanup_socket = socket.to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    unlink_owned_locked(&cleanup_socket, identity);
                })
                .await;
                return Err(format!("{}: {err}", socket.display()));
            }
        };

        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await;
        });
        Ok(Self {
            socket: socket.to_owned(),
            identity,
            stop: Some(stop),
            server,
        })
    }

    async fn shut(mut self) {
        let socket = self.socket.clone();
        let identity = self.identity;
        let _ = tokio::task::spawn_blocking(move || {
            unlink_owned_locked(&socket, identity);
        })
        .await;
        self.stop.take();
        let _ = timeout(LAST_REQUESTS, &mut self.server).await;
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// RAII guard for the exclusive POSIX advisory file lock on `<folder>/.cd.lock`.
///
/// The lock file is intentionally left in place after unlocking: unlinking an active `flock` lock
/// file breaks mutual exclusion between concurrent processes.
struct DoorLock(std::fs::File);

impl Drop for DoorLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn verify_folder_permissions(folder: &Path) -> Result<(), String> {
    let meta =
        std::fs::symlink_metadata(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "the folder {} must be a real directory (not a symlink); use mode 2750",
            folder.display()
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o027 != 0 {
        return Err(format!(
            "the folder {} must not be writable by the group or reachable by others; use mode 2750",
            folder.display()
        ));
    }
    Ok(())
}

fn lock_folder(folder: &Path, socket: &Path) -> Result<DoorLock, String> {
    let lock_path = folder.join(LOCK_FILE_NAME);
    if lock_path == socket {
        return Err(format!(
            "{}: socket name conflicts with operator door lock file",
            socket.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "{}: operator door lock path must be a regular file",
            lock_path.display()
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(LOCK_FILE_MODE)
        .open(&lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{}: operator door lock path must be a regular file",
            lock_path.display()
        ));
    }
    file.lock()
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    Ok(DoorLock(file))
}

fn unlink_owned_locked(socket: &Path, identity: (u64, u64)) {
    let Some(folder) = socket.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Ok(_lock) = lock_folder(folder, socket) else {
        return;
    };
    if let Ok(meta) = std::fs::symlink_metadata(socket)
        && (meta.dev(), meta.ino()) == identity
    {
        let _ = std::fs::remove_file(socket);
    }
}

/// Remove a socket that a killed server left behind while holding the folder lock.
///
/// Refuses non-sockets, live sockets, and sockets whose liveness cannot be disproved (only
/// `ErrorKind::ConnectionRefused` proves no listener is attached).
fn clear_locked(socket: &Path) -> Result<(), String> {
    let Ok(found) = std::fs::symlink_metadata(socket) else {
        return Ok(());
    };
    if !found.file_type().is_socket() {
        return Err(format!("{} is there and is no socket", socket.display()));
    }
    match StdUnixStream::connect(socket) {
        Ok(_) => {
            return Err(format!(
                "another copy already serves {}; give each its own name",
                socket.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
        Err(err) => {
            return Err(format!(
                "cannot verify whether {} is active ({err}); refusing to remove it",
                socket.display()
            ));
        }
    }
    match std::fs::remove_file(socket) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("{}: {err}", socket.display())),
    }
}

/// Choose a temporary sibling socket path in `folder` when it fits inside `sun_path`.
fn temp_socket_path(folder: &Path, socket: &Path) -> Option<PathBuf> {
    let candidate = folder.join(format!(
        ".cd.{}.{}.sock",
        std::process::id(),
        random_base64url(6)
    ));
    if candidate != socket && candidate.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES {
        Some(candidate)
    } else {
        None
    }
}

/// Bind a non-blocking Unix listener and publish it at `socket` already having mode `0o660`,
/// returning the listener and its `(dev, ino)` inode identity.
///
/// Binds to a hidden sibling path first, sets `0o660`, verifies mode, and atomically links it into
/// `socket` with `hard_link` (create-if-absent, never overwriting a live socket) before removing
/// the temporary name. Falls back to direct bind + chmod only if the temporary path exceeds
/// `sun_path`, re-verifying folder permissions before publishing and verifying the socket mode
/// before returning.
fn bind_with_mode(folder: &Path, socket: &Path) -> Result<(StdUnixListener, (u64, u64)), String> {
    verify_folder_permissions(folder)?;

    // A hard link can publish a pathname too long for a client to connect to.
    if socket.as_os_str().as_bytes().len() > MAX_SUN_PATH_BYTES {
        return Err(format!(
            "{}: socket path exceeds {MAX_SUN_PATH_BYTES}-byte Unix sun_path limit",
            socket.display()
        ));
    }

    if let Some(tmp) = temp_socket_path(folder, socket) {
        let listener =
            StdUnixListener::bind(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        if let Err(err) = listener.set_nonblocking(true) {
            drop(listener);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{}: {err}", tmp.display()));
        }
        if let Err(err) =
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(SOCKET_MODE))
        {
            drop(listener);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{}: {err}", tmp.display()));
        }
        let identity = match std::fs::symlink_metadata(&tmp) {
            Ok(meta)
                if meta.file_type().is_socket()
                    && (meta.permissions().mode() & 0o777) == SOCKET_MODE =>
            {
                (meta.dev(), meta.ino())
            }
            Ok(meta) => {
                let actual = meta.permissions().mode() & 0o777;
                drop(listener);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!(
                    "{}: unexpected socket mode {actual:04o} (expected {SOCKET_MODE:04o})",
                    tmp.display()
                ));
            }
            Err(err) => {
                drop(listener);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("{}: {err}", tmp.display()));
            }
        };
        if let Err(err) = std::fs::hard_link(&tmp, socket) {
            drop(listener);
            let _ = std::fs::remove_file(&tmp);
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(format!(
                    "another copy already serves {}; give each its own name",
                    socket.display()
                ));
            }
            return Err(format!("{}: {err}", socket.display()));
        }
        if let Err(err) = std::fs::remove_file(&tmp)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            drop(listener);
            if let Ok(meta) = std::fs::symlink_metadata(socket)
                && (meta.dev(), meta.ino()) == identity
            {
                let _ = std::fs::remove_file(socket);
            }
            return Err(format!(
                "failed removing temporary socket {}: {err}",
                tmp.display()
            ));
        }
        return Ok((listener, identity));
    }

    if std::fs::symlink_metadata(socket).is_ok() {
        return Err(format!(
            "another copy already serves {}; give each its own name",
            socket.display()
        ));
    }

    let listener = StdUnixListener::bind(socket).map_err(|err| {
        if matches!(
            err.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::AlreadyExists
        ) {
            format!(
                "another copy already serves {}; give each its own name",
                socket.display()
            )
        } else {
            format!("{}: {err}", socket.display())
        }
    })?;
    if let Err(err) = listener.set_nonblocking(true) {
        drop(listener);
        let _ = std::fs::remove_file(socket);
        return Err(format!("{}: {err}", socket.display()));
    }
    if let Err(err) = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(SOCKET_MODE))
    {
        drop(listener);
        let _ = std::fs::remove_file(socket);
        return Err(format!("{}: {err}", socket.display()));
    }
    let identity = match std::fs::symlink_metadata(socket) {
        Ok(meta)
            if meta.file_type().is_socket()
                && (meta.permissions().mode() & 0o777) == SOCKET_MODE =>
        {
            (meta.dev(), meta.ino())
        }
        Ok(meta) => {
            let actual = meta.permissions().mode() & 0o777;
            drop(listener);
            let _ = std::fs::remove_file(socket);
            return Err(format!(
                "{}: unexpected socket mode {actual:04o} (expected {SOCKET_MODE:04o})",
                socket.display()
            ));
        }
        Err(err) => {
            drop(listener);
            let _ = std::fs::remove_file(socket);
            return Err(format!("{}: {err}", socket.display()));
        }
    };
    Ok((listener, identity))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::net::UnixStream;
    use tokio::sync::Barrier;

    use super::*;

    struct TempFolder(PathBuf);

    impl TempFolder {
        fn new(mode: u32) -> Self {
            let dir = std::env::temp_dir().join(format!("oxi-auth-door-{}", random_base64url(8)));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(dir)
        }

        fn new_for_fallback(mode: u32) -> Self {
            let base = std::env::temp_dir();
            let prefix = format!("oxi-auth-door-fb-{}-", random_base64url(4));
            let current = base.join(&prefix).as_os_str().as_bytes().len();
            let pad = 93usize.saturating_sub(current);
            let dir = base.join(format!("{prefix}{}", "a".repeat(pad)));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sorted_dir_entries(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    }

    #[tokio::test]
    async fn published_socket_has_mode_0660_from_first_observation() {
        let dir = TempFolder::new(0o750);
        let socket = dir.0.join("operator.sock");
        assert!(
            temp_socket_path(&dir.0, &socket).is_some(),
            "test folder path must fit in sun_path: {}",
            socket.display()
        );

        let stop = Arc::new(AtomicBool::new(false));
        let bad_mode = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let watch_socket = socket.clone();
        let watch_stop = Arc::clone(&stop);
        let watch_bad = Arc::clone(&bad_mode);
        let watch_seen = Arc::clone(&seen);
        let watcher = std::thread::spawn(move || {
            while !watch_stop.load(Ordering::Relaxed) {
                if let Ok(meta) = std::fs::symlink_metadata(&watch_socket) {
                    let mode = meta.permissions().mode() & 0o777;
                    watch_seen.fetch_add(1, Ordering::Relaxed);
                    if mode != SOCKET_MODE {
                        watch_bad.store(mode, Ordering::Relaxed);
                        break;
                    }
                }
            }
        });

        for _ in 0..25 {
            let opened = Opened::new(&socket, Router::new()).await.unwrap();
            let mode = std::fs::symlink_metadata(&socket)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, SOCKET_MODE);
            assert!(
                UnixStream::connect(&socket).await.is_ok(),
                "renamed listener must accept connections"
            );
            assert_eq!(
                sorted_dir_entries(&dir.0),
                vec![
                    std::ffi::OsString::from(LOCK_FILE_NAME),
                    std::ffi::OsString::from("operator.sock"),
                ],
                "no leftover temporary socket files may remain"
            );
            opened.shut().await;
            assert!(!socket.exists());
        }

        stop.store(true, Ordering::Relaxed);
        watcher.join().unwrap();

        assert_eq!(
            bad_mode.load(Ordering::Relaxed),
            0,
            "observer caught socket with non-0o660 mode: {:o}",
            bad_mode.load(Ordering::Relaxed)
        );
        assert!(
            seen.load(Ordering::Relaxed) > 0,
            "observer must have observed the published socket"
        );
    }

    #[test]
    fn a_short_temporary_name_does_not_allow_an_unreachable_socket() {
        let dir = TempFolder::new(0o750);
        let socket = dir.0.join("a".repeat(MAX_SUN_PATH_BYTES + 1));
        assert!(temp_socket_path(&dir.0, &socket).is_some());
        let error = bind_with_mode(&dir.0, &socket).unwrap_err();
        assert!(error.contains("sun_path"));
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn temp_socket_path_respects_sun_path_limit() {
        let short_dir = PathBuf::from("/tmp/d");
        let short_sock = short_dir.join("operator.sock");
        let tmp = temp_socket_path(&short_dir, &short_sock).expect("short path fits");
        assert!(tmp.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES);
        assert_eq!(tmp.parent(), Some(short_dir.as_path()));
        assert_ne!(tmp, short_sock);

        let long_dir = PathBuf::from(format!("/tmp/{}", "a".repeat(90)));
        let long_sock = long_dir.join("s.sock");
        assert!(
            temp_socket_path(&long_dir, &long_sock).is_none(),
            "overlong temp path must fall back instead of failing bind"
        );
    }

    #[tokio::test]
    async fn bind_with_mode_refuses_to_overwrite_existing_socket_and_leaves_no_temp_files() {
        let dir = TempFolder::new(0o750);
        let socket = dir.0.join("operator.sock");
        let first = Opened::new(&socket, Router::new()).await.unwrap();
        let original_meta = std::fs::symlink_metadata(&socket).unwrap();
        let original_identity = (original_meta.dev(), original_meta.ino());
        assert_eq!(first.identity, original_identity);

        // Even if two processes race past `clear()`, atomic `hard_link` refuses to overwrite.
        let race_err = bind_with_mode(&dir.0, &socket).unwrap_err();
        assert!(
            race_err.contains("already serves"),
            "unexpected race error: {race_err}"
        );
        let opened_err = Opened::new(&socket, Router::new()).await.err().unwrap();
        assert!(
            opened_err.contains("already serves"),
            "unexpected Opened::new error: {opened_err}"
        );

        let after_meta = std::fs::symlink_metadata(&socket).unwrap();
        assert_eq!((after_meta.dev(), after_meta.ino()), original_identity);
        assert!(
            UnixStream::connect(&socket).await.is_ok(),
            "original live socket must remain reachable after losing race"
        );
        assert_eq!(
            sorted_dir_entries(&dir.0),
            vec![
                std::ffi::OsString::from(LOCK_FILE_NAME),
                std::ffi::OsString::from("operator.sock"),
            ],
            "failed link must not leave temporary sibling socket files behind"
        );

        first.shut().await;
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn concurrent_startup_against_stale_socket_serializes_and_preserves_winner() {
        let dir = TempFolder::new(0o750);
        let socket = dir.0.join("operator.sock");

        // Leave behind a genuine stale socket (listener dropped without unlinking).
        let stale = StdUnixListener::bind(&socket).unwrap();
        drop(stale);
        assert!(socket.exists());

        const CONTENDERS: usize = 8;
        let barrier = Arc::new(Barrier::new(CONTENDERS));
        let mut tasks = Vec::with_capacity(CONTENDERS);
        for _ in 0..CONTENDERS {
            let sock = socket.clone();
            let start = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                Opened::new(&sock, Router::new()).await
            }));
        }

        let mut winners = Vec::new();
        let mut losers = Vec::new();
        for task in tasks {
            match task.await.unwrap() {
                Ok(opened) => winners.push(opened),
                Err(err) => losers.push(err),
            }
        }

        assert_eq!(
            winners.len(),
            1,
            "exactly one contender must claim the door; losers={losers:?}"
        );
        assert_eq!(losers.len(), CONTENDERS - 1);
        for err in &losers {
            assert!(
                err.contains("already serves"),
                "expected 'already serves' for losing contender, got: {err}"
            );
        }

        let winner = winners.pop().unwrap();
        let meta = std::fs::symlink_metadata(&socket).unwrap();
        assert_eq!((meta.dev(), meta.ino()), winner.identity);
        assert_eq!(meta.permissions().mode() & 0o777, SOCKET_MODE);
        assert!(
            UnixStream::connect(&socket).await.is_ok(),
            "winning listener socket must remain live after concurrent startup race"
        );
        assert_eq!(
            sorted_dir_entries(&dir.0),
            vec![
                std::ffi::OsString::from(LOCK_FILE_NAME),
                std::ffi::OsString::from("operator.sock"),
            ]
        );

        winner.shut().await;
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn shut_preserves_socket_replaced_by_another_listener() {
        let dir = TempFolder::new(0o750);
        let socket = dir.0.join("operator.sock");
        let first = Opened::new(&socket, Router::new()).await.unwrap();

        // Simulate external unlink + replacement by a new listener on the same path.
        std::fs::remove_file(&socket).unwrap();
        let second = Opened::new(&socket, Router::new()).await.unwrap();
        assert_ne!(first.identity, second.identity);

        // Shutting down the old listener must NOT delete the replacement listener's socket.
        first.shut().await;
        let current_meta = std::fs::symlink_metadata(&socket).unwrap();
        assert_eq!((current_meta.dev(), current_meta.ino()), second.identity);
        assert!(
            UnixStream::connect(&socket).await.is_ok(),
            "replacement listener socket must stay alive when old listener shuts down"
        );

        // Shutting down the current owner removes its own socket cleanly.
        second.shut().await;
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn fallback_path_checks_folder_permissions_before_binding_and_sets_0660() {
        let dir = TempFolder::new_for_fallback(0o755);
        let socket = dir.0.join("s.sock");
        assert!(
            temp_socket_path(&dir.0, &socket).is_none(),
            "expected fallback path for long directory: {}",
            socket.display()
        );
        assert!(socket.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES);

        // Overly open folder must be refused BEFORE publishing a socket or creating a lock file.
        let perm_err = bind_with_mode(&dir.0, &socket).unwrap_err();
        assert!(
            perm_err.contains("2750"),
            "unexpected folder error: {perm_err}"
        );
        assert!(!socket.exists());
        assert!(!dir.0.join(LOCK_FILE_NAME).exists());

        // Restricting the folder to 0750 allows fallback publication with mode 0660.
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o750)).unwrap();
        let opened = Opened::new(&socket, Router::new()).await.unwrap();
        let meta = std::fs::symlink_metadata(&socket).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, SOCKET_MODE);
        assert_eq!((meta.dev(), meta.ino()), opened.identity);
        assert!(UnixStream::connect(&socket).await.is_ok());

        // Second bind on fallback path refuses cleanly without clobbering the live socket.
        let dup_err = bind_with_mode(&dir.0, &socket).unwrap_err();
        assert!(
            dup_err.contains("already serves"),
            "unexpected duplicate fallback error: {dup_err}"
        );

        opened.shut().await;
        assert!(!socket.exists());
    }

    #[test]
    fn lock_folder_refuses_symlink_lock_file() {
        let dir = TempFolder::new(0o750);
        let target = dir.0.join("target");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, dir.0.join(LOCK_FILE_NAME)).unwrap();
        let err = lock_folder(&dir.0, &dir.0.join("operator.sock"))
            .err()
            .expect("symlink lock path must be refused");
        assert!(err.contains("regular file"), "unexpected error: {err}");
    }
}
