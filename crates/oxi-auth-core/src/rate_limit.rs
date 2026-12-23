use std::fmt;

use crate::error::{AuthError, AuthResult};

/// Rate limit of an endpoint. The window starts with the first request in it, so a burst at the
/// end of one window and the start of the next may reach almost twice the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub max_requests: u32,
    pub window_secs: u64,
}

impl RateLimitPolicy {
    pub fn new(max_requests: u32, window_secs: u64) -> AuthResult<Self> {
        let policy = Self {
            max_requests,
            window_secs,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Ensure both `max_requests` and `window_secs` are strictly positive.
    pub fn validate(&self) -> AuthResult<()> {
        if self.max_requests == 0 || self.window_secs == 0 {
            return Err(AuthError::InvalidConfig(
                "rate limit max_requests and window_secs must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    /// Enrolling and changing second factors: 5 requests per 60 seconds per person.
    pub const fn mfa_default() -> Self {
        Self {
            max_requests: 5,
            window_secs: 60,
        }
    }

    /// Refreshes of one session: 30 per 60 seconds.
    pub const fn refresh_default() -> Self {
        Self {
            max_requests: 30,
            window_secs: 60,
        }
    }

    /// Failures of one network in one area: 200 per 15 minutes. A library is one address.
    pub const fn network_failures_default() -> Self {
        Self {
            max_requests: 200,
            window_secs: 900,
        }
    }

    /// First steps one network may start, successful or not: 1000 per 15 minutes. It bounds the
    /// load, guessing is stopped elsewhere.
    pub const fn network_requests_default() -> Self {
        Self {
            max_requests: 1_000,
            window_secs: 900,
        }
    }

    /// Email codes to one person on a device they have used: 5 per 15 minutes.
    pub const fn email_code_known_device() -> Self {
        Self {
            max_requests: 5,
            window_secs: 900,
        }
    }

    /// Email codes to one address across all known devices together: 50 a day.
    pub const fn email_code_known_day() -> Self {
        Self {
            max_requests: 50,
            window_secs: 86_400,
        }
    }

    /// Email codes to one address for strangers from one network: 3 per 15 minutes. The network is
    /// a part of the key, so a stranger elsewhere cannot use up the owner's letters.
    pub const fn email_code_network() -> Self {
        Self {
            max_requests: 3,
            window_secs: 900,
        }
    }

    /// Email codes to one address for strangers from one network: 5 a day. Stops a single attacker
    /// from exhausting the daily cap for the owner's new devices.
    pub const fn email_code_network_day() -> Self {
        Self {
            max_requests: 5,
            window_secs: 86_400,
        }
    }

    /// Email codes to one address for all strangers together: 50 a day.
    pub const fn email_code_day() -> Self {
        Self {
            max_requests: 50,
            window_secs: 86_400,
        }
    }

    /// Reading pages of the organization's audit log: 60 per 60 seconds per person.
    pub const fn audit_read_default() -> Self {
        Self {
            max_requests: 60,
            window_secs: 60,
        }
    }

    /// Exporting the organization's audit log: 5 per 5 minutes per person.
    pub const fn audit_export_default() -> Self {
        Self {
            max_requests: 5,
            window_secs: 300,
        }
    }

    /// Checking one's own rights via `POST /v1/auth/can`: 60 per 60 seconds per person.
    pub const fn rights_can_interactive_default() -> Self {
        Self {
            max_requests: 60,
            window_secs: 60,
        }
    }

    /// Checking user rights as a service via `POST /v1/auth/can`: 300 per 60 seconds per service.
    pub const fn rights_can_service_default() -> Self {
        Self {
            max_requests: 300,
            window_secs: 60,
        }
    }

    /// Sign-in starts per project-defined name (such as a member card): 10 per 15 minutes.
    pub const fn own_name_default() -> Self {
        Self {
            max_requests: 10,
            window_secs: 900,
        }
    }

    /// Phone codes to one person on a device they have used: 3 per 15 minutes.
    pub const fn phone_code_known_device() -> Self {
        Self {
            max_requests: 3,
            window_secs: 900,
        }
    }

    /// Phone codes to one person on a known device across a day: 5 per 24 hours.
    pub const fn phone_code_known_device_day() -> Self {
        Self {
            max_requests: 5,
            window_secs: 86_400,
        }
    }

    /// Phone codes to one number from one network: 2 per 15 minutes.
    pub const fn phone_code_network() -> Self {
        Self {
            max_requests: 2,
            window_secs: 900,
        }
    }

    /// Phone codes to one number across all networks and tenants: 5 per 24 hours.
    pub const fn phone_code_day() -> Self {
        Self {
            max_requests: 5,
            window_secs: 86_400,
        }
    }

    /// Phone codes to one E.164 country+operator prefix from one network: 5 per 15 minutes.
    /// Stops sequential number pumping against an operator block.
    pub const fn phone_code_prefix_network() -> Self {
        Self {
            max_requests: 5,
            window_secs: 900,
        }
    }

    /// Phone codes across all numbers from one IP: 10 per 15 minutes.
    pub const fn phone_code_ip() -> Self {
        Self {
            max_requests: 10,
            window_secs: 900,
        }
    }

    /// Phone codes across all numbers from one IP in a day: 25 per 24 hours.
    pub const fn phone_code_ip_day() -> Self {
        Self {
            max_requests: 25,
            window_secs: 86_400,
        }
    }
}

/// Name of a count.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CountKey<'a> {
    pub name: &'a str,
    /// The count must outlive a restart and an outage, so it is always kept in PostgreSQL.
    pub lasting: bool,
}

impl fmt::Debug for CountKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountKey")
            .field("lasting", &self.lasting)
            .finish_non_exhaustive()
    }
}

impl<'a> CountKey<'a> {
    pub const fn recent(name: &'a str) -> Self {
        Self {
            name,
            lasting: false,
        }
    }

    pub const fn lasting(name: &'a str) -> Self {
        Self {
            name,
            lasting: true,
        }
    }
}

/// How many attempts fit under one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub max: u32,
    /// Seconds from the first attempt after which the count starts again. `None`: never by itself.
    pub window_secs: Option<u64>,
}

impl From<RateLimitPolicy> for Limit {
    fn from(policy: RateLimitPolicy) -> Self {
        Self {
            max: policy.max_requests,
            window_secs: Some(policy.window_secs),
        }
    }
}

/// Answer of an [`AttemptStore`](crate::ports::AttemptStore) to one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// The attempt is counted. `used` includes it and is different for every attempt.
    Allowed { used: u32 },
    /// Nothing is counted. `retry_after_secs` is `None` when the count never starts again.
    Refused { retry_after_secs: Option<u64> },
}
