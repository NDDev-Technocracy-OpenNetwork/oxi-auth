//! Health, readiness, and signing keys.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use oxi_auth_core::AuthResult;
use oxi_auth_core::dto::{ErrorResponse, HealthResponse, ReadyResponse};
use oxi_auth_core::erasure::{
    BaseMark, ErasureJournal, JournalCheck, JournalEntry, NotReady, Readiness, RecoveryTask,
    ReplayStop, readiness,
};
use oxi_auth_core::jwt::JwkSet;
use oxi_auth_core::keys::{JWKS_MAX_AGE_SECS, SigningStatus, seconds_until};
use oxi_auth_core::ports::{BreachListKind, ErasureStore, PeopleStore, SessionStore};

use crate::error::HttpAuthError;
use crate::state::AuthRouterState;

const ACCESS_KEYS_PATH: &str = "/.well-known/jwks.json";
const ID_KEYS_PATH: &str = "/.well-known/id-token-jwks.json";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(ACCESS_KEYS_PATH, get(access_keys))
        .route(ID_KEYS_PATH, get(id_keys))
}

/// Whether this is the address of a key set. Only those may be cached.
pub(crate) fn is_key_set(path: &str) -> bool {
    [ACCESS_KEYS_PATH, ID_KEYS_PATH].contains(&path)
}

/// Liveness and readiness probes, mounted only by the standalone router.
pub(crate) fn health_routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
}

/// Cheap liveness probe: `GET /healthz`.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "system",
    responses(
        (status = 200, description = "Service is alive", body = HealthResponse),
    )
)]
pub(crate) async fn healthz(State(state): State<Arc<AuthRouterState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        service: state.service_name.clone(),
        timestamp: state.clock.now(),
    })
}

/// Truthful readiness probe: `GET /readyz`.
/// Checks PG identity & RLS runtime role, PG session authority, erasure replay/recovery state,
/// and that access and ID tokens can be signed.
/// Also tells whether passwords are checked against a real list or the tiny one for tests.
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "system",
    responses(
        (status = 200, description = "Service is ready", body = ReadyResponse),
        (status = 503, description = "Service is not ready", body = ReadyResponse),
    )
)]
pub(crate) async fn readyz(State(state): State<Arc<AuthRouterState>>) -> Response {
    let mut checks = BTreeMap::new();
    let mut ready = true;

    match state.people.health_check().await {
        Ok(()) => {
            checks.insert("postgres_identity_rls".to_owned(), "ok".to_owned());
        }
        Err(_) => {
            ready = false;
            tracing::error!(
                name: "postgres_unavailable",
                target: "oxi_auth.readiness",
                error_category = "database",
                "not ready: PostgreSQL does not answer"
            );
            checks.insert("postgres_identity_rls".to_owned(), "unavailable".to_owned());
        }
    }

    match state.sessions.health_check().await {
        Ok(()) => {
            checks.insert("postgres_session_authority".to_owned(), "ok".to_owned());
        }
        Err(_) => {
            ready = false;
            tracing::error!(
                name: "postgres_unavailable",
                target: "oxi_auth.readiness",
                error_category = "database",
                "not ready: PostgreSQL does not answer"
            );
            checks.insert(
                "postgres_session_authority".to_owned(),
                "unavailable".to_owned(),
            );
        }
    }

    match state.erasure.readiness_state().await {
        Ok(db_state) => {
            let base = match (state.erasure_journal.as_ref(), state.erasure_base_mark) {
                (_, Some(expected)) if expected == db_state.base_mark => BaseMark::Same,
                (_, Some(_)) => BaseMark::Changed,
                (Some(_), None) => BaseMark::Changed,
                (None, None) => BaseMark::Same,
            };
            let open_recovery = db_state
                .recovery
                .as_ref()
                .is_some_and(|recovery| recovery.finished_at.is_none());
            let journal = if open_recovery {
                JournalCheck::Known
            } else if let Some(journal) = &state.erasure_journal {
                match check_journal(journal.as_ref(), state.erasure.as_ref()).await {
                    Ok(check) => check,
                    Err(_) => {
                        ready = false;
                        checks.insert("erasure".to_owned(), "unavailable".to_owned());
                        JournalCheck::Unreachable
                    }
                }
            } else {
                JournalCheck::Known
            };
            if !checks.contains_key("erasure") {
                match readiness(
                    base,
                    db_state.recovery.as_ref(),
                    db_state.stop.as_ref(),
                    journal,
                ) {
                    Readiness::Ready => {
                        checks.insert("erasure".to_owned(), "ok".to_owned());
                    }
                    Readiness::ReadyWithoutJournal => {
                        tracing::warn!(
                            name: "erasure_journal_unreachable",
                            target: "oxi_auth.readiness",
                            error_category = "upstream",
                            "erasure journal did not answer; serving without new erasures"
                        );
                        checks.insert("erasure".to_owned(), "ready_without_journal".to_owned());
                    }
                    Readiness::NotReady(NotReady::RecoveryNeeded) => {
                        ready = false;
                        tracing::error!(
                            name: "erasure_recovery_needed",
                            target: "oxi_auth.readiness",
                            error_category = "internal",
                            "not ready: database restore detected, erasure replay required"
                        );
                        checks.insert("erasure".to_owned(), "recovery_needed".to_owned());
                    }
                    Readiness::NotReady(NotReady::Recovering(task)) => {
                        ready = false;
                        checks.insert(
                            "erasure".to_owned(),
                            format!("recovering: {}", recovery_task_label(&task)),
                        );
                    }
                    Readiness::NotReady(NotReady::Stopped(stop)) => {
                        ready = false;
                        tracing::error!(
                            name: "erasure_replay_stopped",
                            target: "oxi_auth.readiness",
                            error_category = "internal",
                            "not ready: erasure journal replay stopped"
                        );
                        checks.insert(
                            "erasure".to_owned(),
                            format!("stopped: {}", replay_stop_label(&stop)),
                        );
                    }
                }
            }
        }
        Err(_) => {
            ready = false;
            tracing::error!(
                name: "postgres_unavailable",
                target: "oxi_auth.readiness",
                error_category = "database",
                "not ready: PostgreSQL does not answer"
            );
            checks.insert("erasure".to_owned(), "unavailable".to_owned());
        }
    }

    for (check, ring) in [
        ("active_ed25519_signer", state.jwt.access_key_ring()),
        ("id_token_ed25519_signer", state.jwt.id_key_ring()),
    ] {
        let signing = ring
            .read()
            .map_or(SigningStatus::Missing, |ring| ring.signing_status());
        let result = match signing {
            SigningStatus::Active | SigningStatus::Retired { .. } => "ok".to_owned(),
            SigningStatus::Waiting { starts_at } => {
                ready = false;
                let left = seconds_until(starts_at, state.clock.now());
                format!("waiting: the new key is published and starts signing in {left} s")
            }
            SigningStatus::Missing => {
                ready = false;
                "unavailable: no key is allowed to sign".to_owned()
            }
        };
        checks.insert(check.to_owned(), result);
    }

    // The list is loaded before the server starts, so it cannot be missing here.
    let breach_list = match state.password_gate.breach_list_kind() {
        BreachListKind::Production => "ok",
        BreachListKind::Test => "test_list",
    };
    checks.insert("breached_passwords".to_owned(), breach_list.to_owned());

    let body = ReadyResponse {
        status: if ready { "ready" } else { "not_ready" }.to_owned(),
        checks,
        timestamp: state.clock.now(),
    };
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body)).into_response()
}

async fn check_journal<J, S>(journal: &J, store: &S) -> AuthResult<JournalCheck>
where
    J: ErasureJournal + ?Sized,
    S: ErasureStore + ?Sized,
{
    let mut cursor: Option<String> = None;
    let mut unknown = 0usize;
    loop {
        let page = match journal.read(cursor.as_deref()).await {
            Ok(page) => page,
            Err(_) => {
                return Ok(if unknown > 0 {
                    JournalCheck::UnknownLines(unknown)
                } else {
                    JournalCheck::Unreachable
                });
            }
        };
        let mut lines = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            match entry {
                JournalEntry::Line(line) => match line.digest() {
                    Ok(digest) => lines.push((line.erasure(), digest.as_str().to_owned())),
                    Err(_) => unknown = unknown.saturating_add(1),
                },
                JournalEntry::Unreadable { .. } => unknown = unknown.saturating_add(1),
            }
        }
        if !lines.is_empty() {
            unknown = unknown.saturating_add(store.unknown_journal_lines(lines).await?.len());
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    if unknown == 0 {
        Ok(JournalCheck::Known)
    } else {
        Ok(JournalCheck::UnknownLines(unknown))
    }
}

const fn recovery_task_label(task: &RecoveryTask) -> &'static str {
    match task {
        RecoveryTask::CloseAllAccess => "close_all_access",
        RecoveryTask::ReplaceSigningKeys => "replace_signing_keys",
        RecoveryTask::ReadJournal { .. } => "read_journal",
        RecoveryTask::RestartWaiting => "restart_waiting",
        RecoveryTask::RunSteps => "run_steps",
        RecoveryTask::Nothing => "finishing",
    }
}

const fn replay_stop_label(stop: &ReplayStop) -> &'static str {
    match stop {
        ReplayStop::Unreadable { .. } => "unreadable_line",
        ReplayStop::TooShort { .. } => "journal_too_short",
        ReplayStop::TwoLines { .. } => "conflicting_lines",
    }
}

/// Keys for access tokens: everybody who checks callers of an API takes them.
#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    tag = "system",
    responses(
        (status = 200, description = "Public Ed25519 and ML-DSA keys for verifying access tokens", body = JwkSet),
        (status = 503, description = "Signing keys unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn access_keys(
    State(state): State<Arc<AuthRouterState>>,
) -> Result<Response, HttpAuthError> {
    key_set(state.jwt.access_jwks())
}

/// Keys for ID tokens: only for an application that checks that a person signed in to it. An API
/// that took them would accept a token which was never meant for it.
#[utoipa::path(
    get,
    path = "/.well-known/id-token-jwks.json",
    tag = "system",
    responses(
        (status = 200, description = "Public Ed25519 and ML-DSA keys for verifying ID tokens", body = JwkSet),
        (status = 503, description = "Signing keys unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn id_keys(
    State(state): State<Arc<AuthRouterState>>,
) -> Result<Response, HttpAuthError> {
    key_set(state.jwt.id_jwks())
}

fn key_set(set: AuthResult<JwkSet>) -> Result<Response, HttpAuthError> {
    let cache_control = format!("private, max-age={JWKS_MAX_AGE_SECS}");
    Ok(([(CACHE_CONTROL, cache_control)], Json(set?)).into_response())
}
