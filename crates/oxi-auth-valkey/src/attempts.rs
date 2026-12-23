//! Attempt counts on `INCREX`, one command per attempt.

use std::fmt;
use std::time::Duration;

use oxi_auth_core::ports::AttemptStore;
use oxi_auth_core::rate_limit::{CountKey, Limit, Taken};
use oxi_auth_core::{AuthError, AuthResult};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};

/// How long a request may wait for Valkey before PostgreSQL decides instead.
const RESPONSE_TIMEOUT: Duration = Duration::from_millis(500);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);

/// Counts shared by all copies of the server, in Valkey 9.2 or newer.
#[derive(Clone)]
pub struct ValkeyAttemptStore {
    conn: ConnectionManager,
    key_prefix: String,
}

impl fmt::Debug for ValkeyAttemptStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValkeyAttemptStore")
            .field("key_prefix", &self.key_prefix)
            .finish_non_exhaustive()
    }
}

impl ValkeyAttemptStore {
    /// Prepare a connection without opening it. See [`Self::check`].
    pub fn new(valkey_url: &str, key_prefix: impl Into<String>) -> AuthResult<Self> {
        let key_prefix = key_prefix.into();
        if key_prefix.is_empty()
            || !key_prefix
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b':')
        {
            return Err(AuthError::InvalidConfig(
                "valkey key_prefix must be non-empty ASCII graphic characters without ':'"
                    .to_owned(),
            ));
        }
        // The text of the crate may repeat the address, and the address contains the password.
        let invalid = |_| AuthError::InvalidConfig("invalid valkey url".to_owned());
        let client = redis::Client::open(valkey_url).map_err(invalid)?;
        let config = ConnectionManagerConfig::new()
            .set_response_timeout(Some(RESPONSE_TIMEOUT))
            .set_connection_timeout(Some(CONNECTION_TIMEOUT))
            .set_number_of_retries(1);
        let conn = ConnectionManager::new_lazy_with_config(client, config).map_err(invalid)?;
        Ok(Self { conn, key_prefix })
    }

    /// Try to count. [`AuthError::StoreUnavailable`] when Valkey does not answer and
    /// [`AuthError::InvalidConfig`] when it is older than 9.2.
    pub async fn check(&self) -> AuthResult<()> {
        require_increx(&self.conn, &format!("{}:startup_check", self.key_prefix)).await
    }

    fn connection(&self) -> ConnectionManager {
        self.conn.clone()
    }

    fn attempt_key(&self, key: CountKey<'_>) -> String {
        let scope = if key.lasting { "la" } else { "rl" };
        format!("{}:{scope}:{}", self.key_prefix, key.name)
    }
}

impl AttemptStore for ValkeyAttemptStore {
    async fn take(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        if limit.window_secs == Some(0) {
            return Err(AuthError::InvalidConfig(
                "attempt limit window_secs must be > 0".to_owned(),
            ));
        }
        if limit.max == 0 {
            return Ok(Taken::Refused {
                retry_after_secs: limit.window_secs,
            });
        }
        let key = self.attempt_key(key);
        let mut count = redis::cmd("INCREX");
        count.arg(&key);
        if let Some(secs) = limit.window_secs {
            // `ENX`: later attempts do not move the end of the window.
            count.arg("EX").arg(secs).arg("ENX");
        }
        count.arg("BYINT").arg(1).arg("UBOUND").arg(limit.max);
        let ((used, applied), ttl_ms): ((u32, u32), i64) = redis::pipe()
            .add_command(count)
            .cmd("PTTL")
            .arg(&key)
            .query_async(&mut self.connection())
            .await
            .map_err(|err| unavailable(&err))?;
        Ok(if applied == 1 {
            Taken::Allowed { used }
        } else {
            refused(ttl_ms)
        })
    }

    async fn peek(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        if limit.window_secs == Some(0) {
            return Err(AuthError::InvalidConfig(
                "attempt limit window_secs must be > 0".to_owned(),
            ));
        }
        if limit.max == 0 {
            return Ok(Taken::Refused {
                retry_after_secs: limit.window_secs,
            });
        }
        let key = self.attempt_key(key);
        let (used, ttl_ms): (Option<u32>, i64) = redis::pipe()
            .cmd("GET")
            .arg(&key)
            .cmd("PTTL")
            .arg(&key)
            .query_async(&mut self.connection())
            .await
            .map_err(|err| unavailable(&err))?;
        let used = used.unwrap_or(0);
        Ok(if used < limit.max {
            Taken::Allowed { used }
        } else {
            refused(ttl_ms)
        })
    }

    async fn give_back(&self, key: CountKey<'_>) -> AuthResult<()> {
        // `XX`: a window that has ended is not created again.
        redis::cmd("INCREX")
            .arg(self.attempt_key(key))
            .arg("XX")
            .arg("BYINT")
            .arg(-1)
            .arg("LBOUND")
            .arg(0)
            .query_async(&mut self.connection())
            .await
            .map_err(|err| unavailable(&err))
    }

    async fn clear(&self, key: CountKey<'_>) -> AuthResult<()> {
        redis::cmd("DEL")
            .arg(self.attempt_key(key))
            .query_async(&mut self.connection())
            .await
            .map_err(|err| unavailable(&err))
    }
}

/// `PTTL` is negative for a key that never expires and for one that has just expired.
fn refused(ttl_ms: i64) -> Taken {
    let retry_after_secs = match ttl_ms {
        -1 => None,
        _ => Some(u64::try_from(ttl_ms).unwrap_or(0).div_ceil(1000).max(1)),
    };
    Taken::Refused { retry_after_secs }
}

fn error_reason(err: &redis::RedisError) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if err.is_connection_refusal() {
        "connection refused"
    } else if err.is_connection_dropped() {
        "connection dropped"
    } else {
        match err.kind() {
            redis::ErrorKind::AuthenticationFailed => "authentication failed",
            redis::ErrorKind::Io => "io error",
            redis::ErrorKind::InvalidClientConfig => "invalid client config",
            redis::ErrorKind::Server(_) => "server error",
            _ => "valkey error",
        }
    }
}

fn unavailable(err: &redis::RedisError) -> AuthError {
    AuthError::StoreUnavailable(format!(
        "valkey attempt count failed: {}",
        error_reason(err)
    ))
}

/// Try the command itself: 9.2.0-rc1 calls itself 9.2.0 and does not know `ENX` and `UBOUND`.
pub(crate) async fn require_increx(conn: &ConnectionManager, key: &str) -> AuthResult<()> {
    let mut conn = conn.clone();
    let tried: Result<(i64, i64), redis::RedisError> = redis::cmd("INCREX")
        .arg(key)
        .arg("PX")
        .arg(1)
        .arg("ENX")
        .arg("BYINT")
        .arg(1)
        .arg("UBOUND")
        .arg(1)
        .query_async(&mut conn)
        .await;
    let Err(err) = tried else {
        return Ok(());
    };
    if err.kind() != redis::ErrorKind::Server(redis::ServerErrorKind::ResponseError) {
        return Err(AuthError::StoreUnavailable(format!(
            "valkey startup check failed: {}",
            error_reason(&err)
        )));
    }
    let info: String = redis::cmd("INFO")
        .arg("server")
        .query_async(&mut conn)
        .await
        .unwrap_or_default();
    let version = ["valkey_version:", "redis_version:"]
        .iter()
        .find_map(|name| info.lines().find_map(|line| line.strip_prefix(name)))
        .unwrap_or("unknown");
    Err(AuthError::InvalidConfig(format!(
        "Valkey 9.2 or newer is required for attempt limits (INCREX with ENX and UBOUND), \
         this server is {version}"
    )))
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn unavailable_never_echoes_raw_redis_details() {
        let raw = redis::RedisError::from((
            redis::ErrorKind::Client,
            "client failure",
            "redis://default:SuperSecretValkeyPass@192.0.2.23:6379/0 key=alice@example.com"
                .to_owned(),
        ));
        let text = unavailable(&raw).to_string();
        assert!(text.contains("valkey error"), "{text}");
        for hidden in [
            "SuperSecretValkeyPass",
            "192.0.2.23",
            "alice@example.com",
            "redis://",
        ] {
            assert!(!text.contains(hidden), "{hidden} leaked in: {text}");
        }
    }

    #[tokio::test]
    async fn startup_check_failure_omits_url_password_host_and_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let url = format!("redis://default:SuperSecretValkeyPass@127.0.0.1:{port}");
        let store = ValkeyAttemptStore::new(&url, "secret_prefix").unwrap();
        let err = store.check().await.unwrap_err().to_string();
        assert!(err.contains("valkey startup check failed:"), "{err}");
        for hidden in [
            "SuperSecretValkeyPass",
            "127.0.0.1",
            "secret_prefix",
            &port.to_string(),
        ] {
            assert!(!err.contains(hidden), "{hidden} leaked in: {err}");
        }
    }
}
