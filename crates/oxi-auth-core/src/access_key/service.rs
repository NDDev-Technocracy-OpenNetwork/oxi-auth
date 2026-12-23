//! A service and its short access token.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_verify_core::PrincipalKind;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use super::check::Caller;
use super::holder::{HolderStatus, KeyRow};
use crate::claims::{AccessTokenSpec, SERVICE_SUBJECT_PREFIX};

/// Whoever checks a token without asking us learns of a revocation this late.
pub const DEFAULT_SERVICE_TOKEN_SECS: i64 = 300;
pub const MAX_SERVICE_TOKEN_SECS: i64 = 900;

/// A service of one organization. Its rights are its roles, as with a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRow {
    pub id: Uuid,
    pub organization: Uuid,
    /// The name in tokens, chosen once.
    pub client_id: String,
    pub status: HolderStatus,
    /// The APIs the service may go to with a token.
    pub audiences: BTreeSet<String>,
    pub token_secs: i64,
    /// The latest revocation or expired replacement overlap among this service's keys. Tokens
    /// issued up to this timestamp (`iat <= refuse_tokens_until`) are refused by the module,
    /// whichever key they were obtained with.
    ///
    /// Because the frozen Service JWT contract carries no key identifier (`deny_unknown_fields`),
    /// this fail-closed cutoff is intentional: once a replaced key's overlap expires, tokens
    /// minted by the replacement key during overlap (`iat <= works_until`) are also refused, and
    /// the service immediately requests a fresh token with its new key.
    pub refuse_tokens_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, Serialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum ServiceTokenError {
    #[error("the key belongs to another service")]
    OtherService,
    #[error("the service is disabled")]
    ServiceDisabled,
    #[error("the service may not go to this API")]
    AudienceNotAllowed,
    #[error("the key is over in less than a second")]
    KeyIsOver,
}

/// What to issue and for how long.
#[derive(Debug, Clone)]
pub struct ServiceToken {
    pub spec: AccessTokenSpec,
    pub lifetime: Duration,
}

impl ServiceRow {
    /// A token for `audience`, or for the API of the module without one.
    ///
    /// It carries no roles: whoever needs to know asks. It never outlives the key it was got with.
    pub fn token(
        &self,
        caller: Caller,
        key: &KeyRow,
        audience: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<ServiceToken, ServiceTokenError> {
        let own = Caller::Service {
            organization: self.organization,
            service: self.id,
            key: key.id,
        };
        if caller != own {
            return Err(ServiceTokenError::OtherService);
        }
        if self.status != HolderStatus::Active {
            return Err(ServiceTokenError::ServiceDisabled);
        }
        if !key.is_live(now) {
            return Err(ServiceTokenError::KeyIsOver);
        }
        if audience
            .as_ref()
            .is_some_and(|name| !self.audiences.contains(name))
        {
            return Err(ServiceTokenError::AudienceNotAllowed);
        }
        let wanted = Duration::seconds(self.token_secs.clamp(1, MAX_SERVICE_TOKEN_SECS));
        // A token counts whole seconds.
        let left = key.expires_at.map_or(wanted, |end| {
            Duration::seconds((end - now).num_seconds().clamp(0, MAX_SERVICE_TOKEN_SECS))
        });
        let lifetime = wanted.min(left);
        if lifetime < Duration::seconds(1) {
            return Err(ServiceTokenError::KeyIsOver);
        }
        Ok(ServiceToken {
            spec: AccessTokenSpec {
                sub: format!("{SERVICE_SUBJECT_PREFIX}{}", self.client_id),
                client_id: self.client_id.clone(),
                audience,
                tenant_id: self.organization,
                place_id: self.organization,
                principal_kind: PrincipalKind::Service,
                sid: None,
                membership_ver: None,
                auth_time: None,
                scopes: vec![],
                amr: vec!["service_key".to_owned()],
                cnf: None,
            },
            lifetime,
        })
    }

    /// Whether the module still takes a valid token of this service. `issued_at` is its `iat`.
    ///
    /// `iat` counts whole seconds, so a token of the very second of the revocation or overlap end
    /// is refused too. Because the frozen Service JWT contract carries no key identifier, the
    /// `max(works_until)` cutoff is intentionally fail-closed: once a replaced key's overlap
    /// expires (`works_until <= now`), all tokens with `iat <= works_until` (including those
    /// minted by the replacement key during the overlap window) are refused, and the service
    /// immediately obtains a fresh token with its new key.
    pub fn takes_token(&self, issued_at: i64) -> bool {
        self.status == HolderStatus::Active
            && self
                .refuse_tokens_until
                .is_none_or(|until| issued_at > until.timestamp())
    }
}
