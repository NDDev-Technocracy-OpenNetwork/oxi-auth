//! Caller resolution, fresh step-up checks, anti-enumeration normalization, and refusal auditing.

use std::net::SocketAddr;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::dpop::DpopMode;
use oxi_auth_core::merge::{FreshProof, MergeError, Refusal, RefusalCause, Strength};
use oxi_auth_core::ports::{Actor, MergeAsker, MergeStore, RoleStore};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::rights::{Access, Confirmation, DenialAnswer, Question, auth};
use oxi_auth_core::secret::{SecretString, domain_hash_hex};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{AuthPrincipal, confirmation_of, require_fresh_step_up, resolve_client_ip};
use crate::rooms::shared::audit::record_refusal;
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::state::AuthRouterState;
use crate::verifier::refused;

pub(super) async fn enforce_merge_rate_limit(
    state: &AuthRouterState,
    caller: &InteractiveUser,
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    route: &'static str,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    let client_ip = resolve_client_ip(peer, headers, &state.trusted_proxies);
    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        state,
        &format!("merges_ip:{ip_hash}"),
        state.network_requests,
        Some(caller.tenant_id),
        route,
        now,
    )
    .await
}

pub(super) fn record_merge_code_failure(
    state: &AuthRouterState,
    caller: &InteractiveUser,
    now: DateTime<Utc>,
) {
    let event = AuthAuditEvent::new(
        caller.tenant_id,
        AuthAuditAction::MemberRecordsJoined,
        AuditOutcome::Denied,
        now,
    )
    .with_actor(caller.person_id)
    .with_session(caller.sid.clone())
    .with_error_code(AuthError::InvalidEmailOtp.code())
    .with_metadata("purpose", "merge_confirmation");
    record_refusal(state, event);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallerRole {
    Themself,
    Administrator,
}

pub(super) async fn resolve_merge_asker(
    state: &AuthRouterState,
    caller: &InteractiveUser,
    kept: Uuid,
    gone: Uuid,
    second_access_token: Option<&SecretString>,
    now: DateTime<Utc>,
) -> Result<(MergeAsker, CallerRole), HttpAuthError> {
    if kept == gone {
        let role = if caller.person_id == kept {
            CallerRole::Themself
        } else {
            CallerRole::Administrator
        };
        return Err(handle_merge_error(
            state,
            caller,
            role,
            AuthAuditAction::MemberRecordsJoined,
            Refusal::from(RefusalCause::SameRecord).into(),
            now,
        )
        .await);
    }

    if caller.person_id == kept || caller.person_id == gone {
        require_fresh_step_up(state, caller, now).await?;
        let mut proofs = vec![fresh_proof(caller)];
        if let Some(token) = second_access_token {
            let (claims, cnf) = state
                .jwt
                .verify_access_token_with_cnf(token.expose_secret(), now)
                .map_err(refused)?;
            // A DPoP-bound access token cannot be accepted inside a JSON body without proving
            // possession of its bound key, and Required mode rejects unbound Bearer tokens too.
            if cnf.is_some() || state.dpop_mode == DpopMode::Required {
                return Err(AuthError::InvalidDpopProof.into());
            }
            let second = AuthPrincipal::finish_verified_claims(claims, state, now).await?;
            if second.is_locked() {
                return Err(AuthError::SessionLocked.into());
            }
            let second_user = second.interactive()?;
            require_fresh_step_up(state, second_user, now).await?;
            proofs.push(fresh_proof(second_user));
        }
        // Check that both records have a fresh session BEFORE reading from PostgreSQL, so an
        // unknown UUID answers `proof_needed` identically to an existing foreign record.
        let other = if caller.person_id == kept { gone } else { kept };
        if !proofs.iter().any(|proof| proof.record == other) {
            return Err(handle_merge_error(
                state,
                caller,
                CallerRole::Themself,
                AuthAuditAction::MemberRecordsJoined,
                Refusal::from(RefusalCause::ProofMissing { record: other }).into(),
                now,
            )
            .await);
        }
        return Ok((
            MergeAsker::Themself {
                proofs,
                keep_entrances: Vec::new(),
            },
            CallerRole::Themself,
        ));
    }

    if second_access_token.is_some() {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "second_access_token is only used when merging your own records",
        ));
    }
    ensure_admin_here(state, caller, AuthAuditAction::MemberRecordsJoined, now).await?;
    Ok((
        MergeAsker::Administrator {
            actor: Actor {
                person_id: caller.person_id,
                confirmation: Confirmation::Fresh,
                session: caller.sid.parse().ok(),
            },
            second_factor: caller.has_verified_mfa(),
        },
        CallerRole::Administrator,
    ))
}

pub(super) async fn resolve_separation_asker(
    state: &AuthRouterState,
    caller: &InteractiveUser,
    merge_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(MergeAsker, CallerRole), HttpAuthError> {
    let own_merges = state.merges.merges_of(caller.person_id).await?;
    if own_merges
        .iter()
        .any(|merge| merge.id == merge_id && merge.kept == caller.person_id)
    {
        require_fresh_step_up(state, caller, now).await?;
        return Ok((
            MergeAsker::Themself {
                proofs: vec![fresh_proof(caller)],
                keep_entrances: Vec::new(),
            },
            CallerRole::Themself,
        ));
    }
    ensure_admin_here(state, caller, AuthAuditAction::MemberRecordsSeparated, now).await?;
    Ok((
        MergeAsker::Administrator {
            actor: Actor {
                person_id: caller.person_id,
                confirmation: Confirmation::Fresh,
                session: caller.sid.parse().ok(),
            },
            second_factor: caller.has_verified_mfa(),
        },
        CallerRole::Administrator,
    ))
}

/// Verify that an administrator manages people in their own session's organization and has a fresh
/// confirmation BEFORE looking up any target record or merge, so stale/non-admin callers cannot
/// distinguish an unknown UUID from an existing one.
pub(super) async fn ensure_admin_here(
    state: &AuthRouterState,
    caller: &InteractiveUser,
    action: AuthAuditAction,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    let confirmation = confirmation_of(state, caller).await?;
    let held = state
        .roles
        .rights_of(
            caller.tenant_id,
            caller.person_id,
            vec![caller.tenant_id],
            now,
        )
        .await?;
    let catalog = state.roles.catalog();
    let question = Question {
        permission: auth::MEMBERS_MANAGE,
        place: caller.tenant_id,
        confirmation,
    };
    match held.check(&catalog, question) {
        Access::Allowed(_) => Ok(()),
        Access::Denied(denial) if denial.for_caller() == DenialAnswer::ConfirmationRequired => {
            Err(handle_merge_error(
                state,
                caller,
                CallerRole::Administrator,
                action,
                AuthError::Denied(denial),
                now,
            )
            .await)
        }
        Access::Denied(_) => Err(handle_merge_error(
            state,
            caller,
            CallerRole::Administrator,
            action,
            Refusal::from(RefusalCause::NoRightsIn {
                organization: caller.tenant_id,
            })
            .into(),
            now,
        )
        .await),
    }
}

/// Normalize `NotFound` into the same refusal as a foreign record and record ONLY the caller-safe
/// refusal code (`for_caller().code()`) into the organization's audit log through the bounded
/// refusal queue.
pub(super) async fn handle_merge_error(
    state: &AuthRouterState,
    caller: &InteractiveUser,
    role: CallerRole,
    action: AuthAuditAction,
    err: AuthError,
    now: DateTime<Utc>,
) -> HttpAuthError {
    let normalized = match err {
        AuthError::NotFound(_) => match role {
            CallerRole::Administrator => Refusal::from(RefusalCause::NoRightsIn {
                organization: caller.tenant_id,
            })
            .into(),
            CallerRole::Themself => Refusal::from(RefusalCause::ProofMissing {
                record: caller.person_id,
            })
            .into(),
        },
        other => other,
    };

    let audit_code: Option<&'static str> = match &normalized {
        AuthError::NotMerged(merge_err) => match &**merge_err {
            MergeError::Refused(refusal) => Some(refusal.for_caller().code()),
            MergeError::Outdated
            | MergeError::NeedsConfirmation(_)
            | MergeError::RefusedByRule { .. } => Some(merge_err.code()),
            MergeError::RuleFailed { .. } => None,
        },
        AuthError::Denied(denial) => Some(denial.for_caller().code()),
        _ => None,
    };
    if let Some(code) = audit_code {
        let event = AuthAuditEvent::new(caller.tenant_id, action, AuditOutcome::Denied, now)
            .with_actor(caller.person_id)
            .with_session(caller.sid.clone())
            .with_error_code(code);
        record_refusal(state, event);
    }

    HttpAuthError::from(normalized)
}

fn fresh_proof(user: &InteractiveUser) -> FreshProof {
    let strength = if user.has_verified_mfa() {
        Strength::Strong
    } else if !user.amr.is_empty() {
        Strength::OneStep
    } else {
        Strength::Closed
    };
    FreshProof {
        record: user.person_id,
        strength,
        entrances: Vec::new(),
    }
}
