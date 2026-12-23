//! The common checks of attempt counts on a real Valkey, and the refusal of an old one.

#[path = "../../oxi-auth-core/tests/contract/attempts.rs"]
mod contract;

use std::collections::HashMap;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxi_auth_core::ports::AttemptStore;
use oxi_auth_core::rate_limit::{CountKey, Limit, Taken};
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_valkey::{AcceleratedAttempts, ValkeyAttemptStore};
use uuid::Uuid;

/// A server that lives as long as the test process: it waits for the end of its input.
struct Valkey {
    name: String,
    container: Child,
}

impl Valkey {
    fn start(version: &str) -> Self {
        let name = format!("oxi-auth-test-attempts-{}", Uuid::now_v7().simple());
        let image = format!("valkey/valkey:{version}-alpine");
        let container = Command::new("docker")
            .args(["run", "--rm", "-i", "--name", &name, "--log-driver", "none"])
            .args(["--memory", "128m", "--tmpfs", "/data:size=64m"])
            .args(["-p", "127.0.0.1::6379", "--entrypoint", "sh", &image, "-c"])
            .arg("valkey-server --save '' --protected-mode no >/dev/null & exec cat >/dev/null")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        Self { name, container }
    }

    async fn connect_with_prefix(&self, prefix: &str) -> Result<ValkeyAttemptStore, AuthError> {
        // The first start may have to download the image.
        for _ in 0..600 {
            if let Some(port) = self.port() {
                let url = format!("redis://127.0.0.1:{port}");
                let store = ValkeyAttemptStore::new(&url, prefix)?;
                match store.check().await {
                    Err(AuthError::StoreUnavailable(_)) => {}
                    answer => return answer.map(|()| store),
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("Valkey did not become ready");
    }

    /// The first answer that is not "no connection yet".
    async fn connect(&self) -> Result<ValkeyAttemptStore, AuthError> {
        self.connect_with_prefix("contract").await
    }

    fn url(&self) -> String {
        let port = self.port().expect("running valkey port");
        format!("redis://127.0.0.1:{port}")
    }

    fn stop(mut self) {
        drop(self.container.stdin.take());
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.container.kill();
        let _ = self.container.wait();
    }

    fn port(&self) -> Option<u16> {
        let out = Command::new("docker")
            .args(["port", &self.name, "6379/tcp"])
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines().next()?.rsplit(':').next()?.parse().ok()
    }
}

/// Minimal fallback AttemptStore test double used solely to observe Valkey -> fallback failover
/// and double-outage fail-closed semantics inside `oxi-auth-valkey` unit/integration tests.
#[derive(Clone, Default)]
struct FallbackProbe {
    counts: Arc<Mutex<HashMap<String, u32>>>,
    calls: Arc<AtomicUsize>,
    fail_outage: Arc<AtomicBool>,
}

impl AttemptStore for FallbackProbe {
    async fn take(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_outage.load(Ordering::SeqCst) {
            return Err(AuthError::StoreUnavailable(
                "fallback store unavailable".to_owned(),
            ));
        }
        if limit.window_secs == Some(0) {
            return Err(AuthError::InvalidConfig(
                "window_secs must be > 0".to_owned(),
            ));
        }
        if limit.max == 0 {
            return Ok(Taken::Refused {
                retry_after_secs: limit.window_secs,
            });
        }
        let mut guard = self.counts.lock().unwrap();
        let entry = guard
            .entry(format!("{}:{}", key.lasting, key.name))
            .or_insert(0);
        if *entry < limit.max {
            *entry += 1;
            Ok(Taken::Allowed { used: *entry })
        } else {
            Ok(Taken::Refused {
                retry_after_secs: limit.window_secs,
            })
        }
    }

    async fn peek(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_outage.load(Ordering::SeqCst) {
            return Err(AuthError::StoreUnavailable(
                "fallback store unavailable".to_owned(),
            ));
        }
        let guard = self.counts.lock().unwrap();
        let used = *guard
            .get(&format!("{}:{}", key.lasting, key.name))
            .unwrap_or(&0);
        if used < limit.max {
            Ok(Taken::Allowed { used })
        } else {
            Ok(Taken::Refused {
                retry_after_secs: limit.window_secs,
            })
        }
    }

    async fn give_back(&self, key: CountKey<'_>) -> AuthResult<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_outage.load(Ordering::SeqCst) {
            return Err(AuthError::StoreUnavailable(
                "fallback store unavailable".to_owned(),
            ));
        }
        let mut guard = self.counts.lock().unwrap();
        if let Some(entry) = guard.get_mut(&format!("{}:{}", key.lasting, key.name)) {
            *entry = entry.saturating_sub(1);
        }
        Ok(())
    }

    async fn clear(&self, key: CountKey<'_>) -> AuthResult<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_outage.load(Ordering::SeqCst) {
            return Err(AuthError::StoreUnavailable(
                "fallback store unavailable".to_owned(),
            ));
        }
        self.counts
            .lock()
            .unwrap()
            .remove(&format!("{}:{}", key.lasting, key.name));
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valkey_counts_attempts() {
    let server = Valkey::start("9.2.2");
    let first = server.connect().await.unwrap();
    let second = server.connect().await.unwrap();
    contract::check_all(first, second).await;
}

#[tokio::test]
async fn an_old_valkey_is_refused_at_the_start() {
    let server = Valkey::start("9.1.5");
    let err = server.connect().await.unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)));
    let message = err.to_string();
    assert!(message.contains("9.2 or newer"), "{message}");
    assert!(message.contains("this server is 9.1.5"), "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valkey_enforces_key_isolation_valid_ttls_and_no_secret_leaks() {
    // 1. Key prefix validation rejects empty, colon, whitespace, and control characters.
    for bad_prefix in ["", "   ", "org:a", "org a", "org\r\na", "org\ta", "org\0a"] {
        assert!(
            matches!(
                ValkeyAttemptStore::new("redis://127.0.0.1:6379", bad_prefix),
                Err(AuthError::InvalidConfig(_))
            ),
            "prefix {bad_prefix:?} must be rejected"
        );
    }

    // 2. Valkey URL credentials never leak in Debug or error messages.
    const SECRET_PASS: &str = "SuperSecretValkeyPassword991827";
    let bad_url_err = ValkeyAttemptStore::new(
        &format!("not-a-scheme://user:{SECRET_PASS}@127.0.0.1:6379"),
        "safe_prefix",
    )
    .unwrap_err();
    assert!(!bad_url_err.to_string().contains(SECRET_PASS));

    let closed_store = ValkeyAttemptStore::new(
        &format!("redis://:{SECRET_PASS}@127.0.0.1:1"),
        "safe_prefix",
    )
    .unwrap();
    assert!(!format!("{closed_store:?}").contains(SECRET_PASS));
    let conn_err = closed_store
        .take(
            CountKey::recent("probe"),
            Limit {
                max: 5,
                window_secs: Some(60),
            },
        )
        .await
        .unwrap_err();
    assert!(!conn_err.to_string().contains(SECRET_PASS), "{conn_err}");

    // 3. Real Valkey 9.2: isolation across prefixes, buckets, and recent vs lasting scopes;
    //    strict TTL enforcement (no immortal keys, no TTL=0).
    let server = Valkey::start("9.2.2");
    let org_a = server.connect_with_prefix("org_a").await.unwrap();
    let org_b = server.connect_with_prefix("org_b").await.unwrap();

    let bucket = format!("login:{}", Uuid::now_v7());
    let limit = Limit {
        max: 2,
        window_secs: Some(30),
    };
    assert_eq!(
        org_a.take(CountKey::recent(&bucket), limit).await.unwrap(),
        Taken::Allowed { used: 1 }
    );
    assert_eq!(
        org_a.take(CountKey::recent(&bucket), limit).await.unwrap(),
        Taken::Allowed { used: 2 }
    );
    assert!(matches!(
        org_a.take(CountKey::recent(&bucket), limit).await.unwrap(),
        Taken::Refused {
            retry_after_secs: Some(1..=30)
        }
    ));

    // Different prefix (org_b) with the EXACT same bucket name is completely isolated.
    assert_eq!(
        org_b.take(CountKey::recent(&bucket), limit).await.unwrap(),
        Taken::Allowed { used: 1 }
    );

    // CountKey::lasting and CountKey::recent with the EXACT same name do NOT collide in Valkey!
    assert_eq!(
        org_a.take(CountKey::lasting(&bucket), limit).await.unwrap(),
        Taken::Allowed { used: 1 },
        "lasting and recent keys with identical names must live in distinct Valkey namespaces"
    );

    // Inspect raw PTTL directly on Valkey 9.2: windowed keys MUST have a bounded positive TTL, NEVER -1 or 0!
    let client = redis::Client::open(server.url()).unwrap();
    let mut raw = client.get_multiplexed_async_connection().await.unwrap();
    let raw_key = format!("org_a:rl:{bucket}");
    let pttl: i64 = redis::cmd("PTTL")
        .arg(&raw_key)
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(
        (1..=30_000).contains(&pttl),
        "windowed key must have bounded positive PTTL (never immortal -1 or 0), got {pttl}"
    );

    // Even after give_back, TTL remains bounded and never becomes immortal (-1).
    org_a.give_back(CountKey::recent(&bucket)).await.unwrap();
    let pttl_after: i64 = redis::cmd("PTTL")
        .arg(&raw_key)
        .query_async(&mut raw)
        .await
        .unwrap();
    assert!(
        (1..=30_000).contains(&pttl_after),
        "PTTL after give_back must remain bounded positive, got {pttl_after}"
    );

    // window_secs == Some(0) MUST fail with InvalidConfig and leave ZERO keys in Valkey.
    let zero_window = format!("zero_win:{}", Uuid::now_v7());
    let err_zero = org_a
        .take(
            CountKey::recent(&zero_window),
            Limit {
                max: 5,
                window_secs: Some(0),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_zero, AuthError::InvalidConfig(_)),
        "window_secs == Some(0) must return InvalidConfig, got {err_zero:?}"
    );
    let exists_zero: i64 = redis::cmd("EXISTS")
        .arg(format!("org_a:rl:{zero_window}"))
        .query_async(&mut raw)
        .await
        .unwrap();
    assert_eq!(exists_zero, 0, "window_secs == 0 must never create a key");

    // limit.max == 0 MUST refuse immediately without creating any key in Valkey.
    let zero_max = format!("zero_max:{}", Uuid::now_v7());
    let res_max0 = org_a
        .take(
            CountKey::recent(&zero_max),
            Limit {
                max: 0,
                window_secs: Some(60),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        res_max0,
        Taken::Refused {
            retry_after_secs: Some(60)
        }
    );
    let exists_max0: i64 = redis::cmd("EXISTS")
        .arg(format!("org_a:rl:{zero_max}"))
        .query_async(&mut raw)
        .await
        .unwrap();
    assert_eq!(exists_max0, 0, "max == 0 must never create a key");

    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valkey_outage_fails_over_to_fallback_and_fails_closed_when_both_fail() {
    let server = Valkey::start("9.2.2");
    let valkey = server.connect_with_prefix("failover").await.unwrap();
    let fallback = FallbackProbe::default();
    let store = AcceleratedAttempts::with_stay(valkey, fallback.clone(), Duration::from_secs(60))
        .await
        .unwrap();
    assert!(store.is_accelerated());

    // 1. Lasting counters ALWAYS bypass Valkey and hit the fallback store directly.
    let lasting_key = format!("lockout:{}", Uuid::now_v7());
    assert_eq!(
        store
            .take(
                CountKey::lasting(&lasting_key),
                Limit {
                    max: 3,
                    window_secs: None
                }
            )
            .await
            .unwrap(),
        Taken::Allowed { used: 1 }
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);

    // 2. InvalidConfig (window_secs == Some(0)) MUST propagate directly WITHOUT tripping Valkey fallback!
    let bad_err = store
        .take(
            CountKey::recent("bad_window"),
            Limit {
                max: 5,
                window_secs: Some(0),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(bad_err, AuthError::InvalidConfig(_)),
        "InvalidConfig must propagate without silent fallback, got {bad_err:?}"
    );
    assert!(
        store.is_accelerated(),
        "InvalidConfig must NOT trip the Valkey outage circuit breaker"
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);

    // 3. Normal recent count goes to Valkey (fallback untouched).
    let recent_key = format!("rl:{}", Uuid::now_v7());
    assert_eq!(
        store
            .take(
                CountKey::recent(&recent_key),
                Limit {
                    max: 2,
                    window_secs: Some(60)
                }
            )
            .await
            .unwrap(),
        Taken::Allowed { used: 1 }
    );
    assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);

    // 4. Kill real Valkey container mid-flight -> seamlessly fails over to fallback store.
    server.stop();
    let failover_key = format!("after_crash:{}", Uuid::now_v7());
    let limit = Limit {
        max: 2,
        window_secs: Some(60),
    };
    assert_eq!(
        store
            .take(CountKey::recent(&failover_key), limit)
            .await
            .unwrap(),
        Taken::Allowed { used: 1 }
    );
    assert!(
        !store.is_accelerated(),
        "Valkey outage must switch AcceleratedAttempts to fallback mode"
    );
    assert_eq!(
        store
            .take(CountKey::recent(&failover_key), limit)
            .await
            .unwrap(),
        Taken::Allowed { used: 2 }
    );
    assert!(matches!(
        store
            .take(CountKey::recent(&failover_key), limit)
            .await
            .unwrap(),
        Taken::Refused {
            retry_after_secs: Some(60)
        }
    ));

    // 5. If BOTH Valkey AND fallback are unavailable -> MUST fail CLOSED (StoreUnavailable), never fail-open!
    fallback.fail_outage.store(true, Ordering::SeqCst);
    let err = store
        .take(CountKey::recent(&failover_key), limit)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthError::StoreUnavailable(_)),
        "double outage must fail closed with StoreUnavailable, got {err:?}"
    );
}
